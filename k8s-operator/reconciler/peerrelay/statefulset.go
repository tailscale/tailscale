// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package peerrelay

import (
	"context"
	"fmt"
	"net/netip"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"tailscale.com/ipn"
	tsoperator "tailscale.com/k8s-operator"
	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/k8s-operator/reconciler"
	"tailscale.com/k8s-operator/reconciler/tailscaled"
	"tailscale.com/kube/kubetypes"
	"tailscale.com/tailcfg"
)

func configSecretName(prName string, idx int32) string {
	return replicaName(prName, idx) + "-config"
}

func peerRelayHostname(pr *tsapi.PeerRelay, idx int32) string {
	prefix := string(pr.Spec.HostnamePrefix)
	if prefix == "" {
		prefix = pr.Name
	}
	return fmt.Sprintf("%s-%d", prefix, idx)
}

func peerRelayTailscaledConfig(pr *tsapi.PeerRelay, idx int32, endpoints []tsapi.PeerRelayEndpoint, authKey *string, loginServer string) ipn.ConfigVAlpha {
	conf := ipn.ConfigVAlpha{
		Version:         "alpha0",
		AcceptDNS:       "false",
		AcceptRoutes:    "false",
		Locked:          "false",
		Hostname:        new(peerRelayHostname(pr, idx)),
		RelayServerPort: new(peerRelayPort(pr)),
		AuthKey:         authKey,
	}

	if loginServer != "" {
		conf.ServerURL = &loginServer
	}

	for _, endpoint := range endpoints {
		addr, err := netip.ParseAddr(endpoint.Address)
		if err != nil {
			continue
		}

		conf.RelayServerStaticEndpoints = append(conf.RelayServerStaticEndpoints, netip.AddrPortFrom(addr, uint16(endpoint.Port)))
	}

	return conf
}

// peerRelayMinCapabilityVersion is the capability version PeerRelay shipped
// in. Every field peerRelayTailscaledConfig writes exists from then on, and
// tailscaled rejects a config file with fields it does not know, so the same
// config is only ever written under a version at or above this one.
const peerRelayMinCapabilityVersion tailcfg.CapabilityVersion = 142

// peerRelayConfigSecret returns the replica's config Secret, with the config
// under the operator's capability version and, when the replica's pod reports
// an older one (runningCapVer), under that version too. containerboot loads the
// newest file no newer than its own version, and the Secret is server-side
// applied, so after an operator upgrade a pod still on the older proxy image
// would otherwise lose the file it runs on, exit on its next restart, and stall
// the OrderedReady roll behind it. Once the pod runs the newer image and
// reports its version, the older file is dropped.
func (r *Reconciler) peerRelayConfigSecret(pr *tsapi.PeerRelay, idx int32, endpoints []tsapi.PeerRelayEndpoint, authKey *string, loginServer string, runningCapVer tailcfg.CapabilityVersion) (*corev1.Secret, error) {
	labels := peerRelayServiceLabels(pr.Name, idx)
	secret, err := tailscaled.NewConfigSecret(tailscaled.ConfigSecretOptions{
		Name:      configSecretName(pr.Name, idx),
		Namespace: r.tailscaleNamespace,
		Labels:    labels,
		Config:    peerRelayTailscaledConfig(pr, idx, endpoints, authKey, loginServer),
	})
	if err != nil {
		return nil, err
	}
	if runningCapVer >= peerRelayMinCapabilityVersion && runningCapVer < tailcfg.CurrentCapabilityVersion {
		current := secret.Data[tsoperator.TailscaledConfigFileName(tailcfg.CurrentCapabilityVersion)]
		secret.Data[tsoperator.TailscaledConfigFileName(runningCapVer)] = current
	}
	return secret, nil
}

func (r *Reconciler) peerRelayStatefulSet(pr *tsapi.PeerRelay, replicas int32, pc *tsapi.ProxyClass) *appsv1.StatefulSet {
	labels := peerRelayLabels(pr.Name)
	ss := tailscaled.NewStatefulSet(tailscaled.StatefulSetOptions{
		Name:               resourceName(pr.Name),
		Namespace:          r.tailscaleNamespace,
		Labels:             labels,
		Image:              r.proxyImage,
		Replicas:           replicas,
		ServiceAccountName: resourceName(pr.Name),
		ConfigSecretNameFunc: func(idx int32) string {
			return configSecretName(pr.Name, idx)
		},
	})

	// The relay server force-sets its UDP socket buffer sizes, which requires NET_ADMIN. Without it, tailscaled falls
	// back to the kernel defaults and relay throughput suffers. A ProxyClass security context replaces this entirely.
	ss.Spec.Template.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{
		Capabilities: &corev1.Capabilities{
			Add: []corev1.Capability{"NET_ADMIN"},
		},
	}

	return tailscaled.ApplyProxyClass(ss, pc, managedLabelKeys, nil)
}

var managedLabelKeys = []string{
	kubetypes.LabelManaged,
	reconciler.LabelParentType,
	reconciler.LabelParentName,
}

func (r *Reconciler) metricsOptions(pr *tsapi.PeerRelay) tailscaled.MetricsOptions {
	return tailscaled.MetricsOptions{
		StatefulSetName: resourceName(pr.Name),
		Namespace:       r.tailscaleNamespace,
		PodLabels:       peerRelayLabels(pr.Name),
		ProxyType:       parentTypePeerRelay,
		ParentName:      pr.Name,

		// Lets the Service watch enqueue this PeerRelay when its metrics Service changes.
		Labels: peerRelayLabels(pr.Name),
	}
}

func (r *Reconciler) getProxyClass(ctx context.Context, pr *tsapi.PeerRelay) (*tsapi.ProxyClass, error) {
	if pr.Spec.ProxyClass == "" {
		return nil, nil
	}

	var pc tsapi.ProxyClass
	if err := r.Get(ctx, types.NamespacedName{Name: pr.Spec.ProxyClass}, &pc); err != nil {
		return nil, fmt.Errorf("failed to get ProxyClass %q: %w", pr.Spec.ProxyClass, err)
	}
	return &pc, nil
}
