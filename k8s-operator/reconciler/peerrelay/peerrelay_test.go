// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package peerrelay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/google/go-cmp/cmp"
	"go.uber.org/zap"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	tailscaleclient "tailscale.com/client/tailscale/v2"

	"tailscale.com/ipn"
	kubeutils "tailscale.com/k8s-operator"
	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/k8s-operator/reconciler/peerrelay"
	"tailscale.com/k8s-operator/reconciler/reconcilertest"
	"tailscale.com/kube/kubetypes"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const (
	tailscaleNamespace = "tailscale"
	testProxyImage     = "tailscale/tailscale:test"
)

func testResolver(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	r := map[string][]netip.Addr{
		"test-0.elb.amazonaws.com": {netip.MustParseAddr("203.0.113.10")},
		"test-1.elb.amazonaws.com": {netip.MustParseAddr("203.0.113.11")},
		// A load balancer spread over several availability zones, returned out of order so the reconciler's
		// sorting is exercised.
		"multi-az.elb.amazonaws.com": {
			netip.MustParseAddr("203.0.113.30"),
			netip.MustParseAddr("203.0.113.20"),
		},
		// A dualstack load balancer answers on both families.
		"dualstack.elb.amazonaws.com": {
			netip.MustParseAddr("2001:db8::10"),
			netip.MustParseAddr("203.0.113.40"),
		},
	}

	if addrs, ok := r[host]; ok {
		return addrs, nil
	}

	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

type expectedService struct {
	Name              string
	Type              corev1.ServiceType
	Port              int32
	NodePort          int32
	Protocol          corev1.Protocol
	Selector          map[string]string
	Labels            map[string]string
	Annotations       map[string]string
	AbsentLabels      []string
	AbsentAnnotations []string
	IPFamilyPolicy    *corev1.IPFamilyPolicy // asserted only when non-nil
	IPFamilies        []corev1.IPFamily      // asserted only when non-nil
}

type statefulSetSpec struct {
	Replicas int32
	Image    string
}

// expectedConfig holds the relay-specific fields asserted against a replica's generated tailscaled config.
type expectedConfig struct {
	RelayServerPort            uint16
	RelayServerStaticEndpoints []netip.AddrPort
}

func TestReconciler_Reconcile(t *testing.T) {
	t.Parallel()

	logger, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}

	tt := []struct {
		Name                  string
		Request               reconcile.Request
		PeerRelay             *tsapi.PeerRelay
		ExistingResources     []client.Object
		ExpectsError          bool
		ExpectedServices      []expectedService
		ExpectedEndpoints     []tsapi.PeerRelayEndpoint
		ExpectedReadyStatus   metav1.ConditionStatus    // asserted only when non-empty
		ExpectedReadyReason   string                    // asserted only when non-empty
		ExpectedConfigs       map[string]expectedConfig // keyed by config Secret name, asserted only when non-nil
		ExpectStatefulSetGone bool                      // assert the StatefulSet does not exist
		ExpectStatefulSetSpec *statefulSetSpec          // asserted only when non-nil
		ExpectPullSecrets     []corev1.LocalObjectReference
		ExpectFinalizer       bool
		ExpectPRDeleted       bool
	}{
		{
			Name:    "ignores-unknown-peer-relay",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "missing"}},
		},
		{
			Name:    "default-replicas",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
			},
			ExpectedServices: []expectedService{
				{
					Name:     "peerrelay-test-0",
					Type:     corev1.ServiceTypeLoadBalancer,
					Port:     41641,
					Protocol: corev1.ProtocolUDP,
					Selector: map[string]string{"statefulset.kubernetes.io/pod-name": "peerrelay-test-0"},
					Labels: map[string]string{
						"tailscale.com/managed":              "true",
						"tailscale.com/parent-resource-type": "peerrelay",
						"tailscale.com/parent-resource":      "test",
						"tailscale.com/peer-relay-replica":   "0",
					},
					Annotations: map[string]string{
						"service.beta.kubernetes.io/aws-load-balancer-type":            "external",
						"service.beta.kubernetes.io/aws-load-balancer-nlb-target-type": "ip",
						"service.beta.kubernetes.io/aws-load-balancer-scheme":          "internet-facing",
						"service.beta.kubernetes.io/aws-load-balancer-ip-address-type": "ipv4",
						"service.beta.kubernetes.io/azure-load-balancer-internal":      "false",
					},
				},
			},
			ExpectFinalizer:       true,
			ExpectStatefulSetSpec: &statefulSetSpec{Replicas: 1, Image: testProxyImage},
		},
		{
			Name:    "multiple-replicas",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(3))},
			},
			ExpectedServices: []expectedService{
				{Name: "peerrelay-test-0", Labels: map[string]string{"tailscale.com/peer-relay-replica": "0"}},
				{Name: "peerrelay-test-1", Labels: map[string]string{"tailscale.com/peer-relay-replica": "1"}},
				{Name: "peerrelay-test-2", Labels: map[string]string{"tailscale.com/peer-relay-replica": "2"}},
			},
			ExpectStatefulSetSpec: &statefulSetSpec{Replicas: 3, Image: testProxyImage},
		},
		{
			Name:    "zero-replicas",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(0))},
			},
			ExpectStatefulSetSpec: &statefulSetSpec{Replicas: 0, Image: testProxyImage},
		},
		{
			Name:    "copies-image-pull-secrets",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
			},
			ExistingResources: []client.Object{
				&corev1.ServiceAccount{
					ObjectMeta:       metav1.ObjectMeta{Name: "proxies", Namespace: tailscaleNamespace},
					ImagePullSecrets: []corev1.LocalObjectReference{{Name: "regcred"}},
				},
			},
			ExpectedServices:      []expectedService{{Name: "peerrelay-test-0"}},
			ExpectStatefulSetSpec: &statefulSetSpec{Replicas: 1, Image: testProxyImage},
			ExpectPullSecrets:     []corev1.LocalObjectReference{{Name: "regcred"}},
		},
		{
			Name:    "scale-down",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(2))},
			},
			ExistingResources: []client.Object{
				managedService("test", 0),
				managedService("test", 1),
				managedService("test", 2),
				managedService("test", 3),
			},
			ExpectedServices: []expectedService{
				{Name: "peerrelay-test-0"},
				{Name: "peerrelay-test-1"},
			},
			ExpectStatefulSetSpec: &statefulSetSpec{Replicas: 2, Image: testProxyImage},
		},
		{
			Name:    "scale-up",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(3))},
			},
			ExistingResources: []client.Object{
				managedService("test", 0),
			},
			ExpectedServices: []expectedService{
				{Name: "peerrelay-test-0"},
				{Name: "peerrelay-test-1"},
				{Name: "peerrelay-test-2"},
			},
		},
		{
			Name:    "scoped",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(1))},
			},
			ExistingResources: []client.Object{
				// A Service belonging to a different PeerRelay must not be touched.
				managedService("other", 5),
			},
			ExpectedServices: []expectedService{
				{Name: "peerrelay-other-5"},
				{Name: "peerrelay-test-0"},
			},
		},
		{
			Name:    "user-annotations",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{Annotations: map[string]string{"example.com/custom": "value"}},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						"example.com/custom": "value",
						"service.beta.kubernetes.io/aws-load-balancer-type":       "external",
						"service.beta.kubernetes.io/aws-load-balancer-scheme":     "internet-facing",
						"service.beta.kubernetes.io/azure-load-balancer-internal": "false",
					},
				},
			},
		},
		{
			Name:    "cloud-annotations",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{Annotations: map[string]string{
						"service.beta.kubernetes.io/aws-load-balancer-scheme":     "internal",
						"service.beta.kubernetes.io/azure-load-balancer-internal": "true",
					}},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						"service.beta.kubernetes.io/aws-load-balancer-scheme":     "internet-facing",
						"service.beta.kubernetes.io/azure-load-balancer-internal": "false",
						// A peer relay listens only on UDP, so the load balancer must health check the pod's
						// /healthz endpoint instead of the port it forwards, which would never answer.
						"service.beta.kubernetes.io/aws-load-balancer-healthcheck-protocol": "http",
						"service.beta.kubernetes.io/aws-load-balancer-healthcheck-port":     "9002",
						"service.beta.kubernetes.io/aws-load-balancer-healthcheck-path":     "/healthz",
					},
				},
			},
		},
		{
			// The AWS address type is a default rather than a forced value. On an IPv6 EKS cluster the pods are
			// IPv6 and the AWS Load Balancer Controller refuses to put them behind an IPv4 load balancer, so the
			// user must be able to ask for dualstack. A dualstack UDP load balancer also needs IPv6 source NAT
			// or the controller rejects it, so that is defaulted on alongside.
			Name:    "dualstack-address-type-is-honoured",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{Annotations: map[string]string{
						ipAddressTypeAnnotation: "dualstack",
					}},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						ipAddressTypeAnnotation: "dualstack",
						ipv6SourceNATAnnotation: "on",
					},
				},
			},
		},
		{
			// A user who sets the source NAT annotation themselves keeps their value, even when it disagrees
			// with what the operator would have chosen.
			Name:    "dualstack-respects-user-source-nat",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{Annotations: map[string]string{
						ipAddressTypeAnnotation: "dualstack",
						ipv6SourceNATAnnotation: "off",
					}},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						ipAddressTypeAnnotation: "dualstack",
						ipv6SourceNATAnnotation: "off",
					},
				},
			},
		},
		{
			// Without a user value the address type defaults to ipv4 and source NAT is left alone, since an
			// IPv4 load balancer has no use for it and the controller rejects it on one.
			Name:    "ipv4-address-type-by-default",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
			},
			ExpectedServices: []expectedService{
				{
					Name:              "peerrelay-test-0",
					Annotations:       map[string]string{ipAddressTypeAnnotation: "ipv4"},
					AbsentAnnotations: []string{ipv6SourceNATAnnotation},
				},
			},
		},
		{
			// spec.service.ipFamilyPolicy and ipFamilies pass straight through to the Service so a dual-stack
			// cluster can be asked for a load balancer that answers on both families.
			Name:    "ip-families-pass-through",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{
						IPFamilyPolicy: new(corev1.IPFamilyPolicyRequireDualStack),
						IPFamilies:     []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol},
					},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name:           "peerrelay-test-0",
					IPFamilyPolicy: new(corev1.IPFamilyPolicyRequireDualStack),
					IPFamilies:     []corev1.IPFamily{corev1.IPv6Protocol, corev1.IPv4Protocol},
				},
			},
		},
		{
			// The reconciler applies via server-side apply, so a drifted Service (wrong Spec.Type, wrong Ports)
			// is restored on reconcile. Kubernetes owns the merge with fields belonging to other managers
			// (cloud LB controller annotations, kube-proxy's NodePort) and preserves them — that contract is
			// exercised in e2e tests where a real API server is available; here we only verify the drift is fixed.
			Name:    "drift-corrected",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(1))},
			},
			ExistingResources: []client.Object{
				&corev1.Service{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "peerrelay-test-0",
						Namespace: tailscaleNamespace,
						Labels: map[string]string{
							"tailscale.com/managed":              "true",
							"tailscale.com/parent-resource-type": "peerrelay",
							"tailscale.com/parent-resource":      "test",
							"tailscale.com/peer-relay-replica":   "0",
						},
						Annotations: map[string]string{
							"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
						},
					},
					Spec: corev1.ServiceSpec{
						Type: corev1.ServiceTypeClusterIP,
						Ports: []corev1.ServicePort{
							{Name: "wrong", Protocol: corev1.ProtocolTCP, Port: 80},
						},
					},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name:     "peerrelay-test-0",
					Type:     corev1.ServiceTypeLoadBalancer,
					Port:     41641,
					Protocol: corev1.ProtocolUDP,
					Labels: map[string]string{
						"tailscale.com/managed": "true",
					},
					Annotations: map[string]string{
						"service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing", // drift corrected
					},
				},
			},
			// No LB ingress seeded, so the PeerRelayReady condition stays Pending.
			ExpectedReadyStatus: metav1.ConditionFalse,
			ExpectedReadyReason: peerrelay.ReasonEndpointsPending,
		},
		{
			// GCP/Azure-style: the LB reports a plain IPv4 address; we surface it verbatim in status.endpoints.
			Name:    "endpoints-populated-from-lb-ip",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(2))},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "1.2.3.4", ""),
				managedServiceWithLB("test", 1, "5.6.7.8", ""),
				// Seed a StatefulSet with both replicas Ready so the writeStatus precedence path can reach
				// ReasonReady. Without this the fake client's fresh StatefulSet would have ReadyReplicas=0 and
				// we'd land in PodsPending instead.
				managedStatefulSet("test", 2, 2),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}, {Name: "peerrelay-test-1"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "1.2.3.4", Port: 41641},
				{Replica: 1, Address: "5.6.7.8", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// All LB IPs assigned but pods haven't reported Ready yet
			Name:    "pods-pending-blocks-ready",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(2))},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "1.2.3.4", ""),
				managedServiceWithLB("test", 1, "5.6.7.8", ""),
				managedStatefulSet("test", 2, 1), // only 1 of 2 pods Ready
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}, {Name: "peerrelay-test-1"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "1.2.3.4", Port: 41641},
				{Replica: 1, Address: "5.6.7.8", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionFalse,
			ExpectedReadyReason: peerrelay.ReasonPodsPending,
		},
		{
			// Hostname-only LBs (AWS NLBs) no longer produce a hard error, the reconciler resolves the hostname
			// to a stable IP and advertises that instead. Here the resolver returns a canned address for the AWS
			// hostname; the endpoint should reflect the resolved IP. The eip-allocations annotation is what
			// signals to the reconciler that hostname resolution is safe — this is our AWS opt-in contract.
			Name:    "hostname-only-lb-is-resolved-to-ip",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{
						Annotations: map[string]string{eipAllocationsAnnotation: "eipalloc-aaaa"},
					},
				},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "", "test-0.elb.amazonaws.com"),
				managedStatefulSet("test", 1, 1),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "203.0.113.10", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// A dualstack load balancer's hostname resolves to addresses in both families, and every one of them
			// is advertised so IPv6-only peers get a direct path while IPv4 peers keep theirs.
			Name:    "dualstack-hostname-advertises-both-families",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{
						Annotations: map[string]string{ipAddressTypeAnnotation: "dualstack"},
					},
				},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "", "dualstack.elb.amazonaws.com"),
				managedStatefulSet("test", 1, 1),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "2001:db8::10", Port: 41641},
				{Replica: 0, Address: "203.0.113.40", Port: 41641},
			},
			ExpectedConfigs: map[string]expectedConfig{
				"peerrelay-test-0-config": {
					RelayServerPort: 41641,
					RelayServerStaticEndpoints: []netip.AddrPort{
						netip.MustParseAddrPort("[2001:db8::10]:41641"),
						netip.MustParseAddrPort("203.0.113.40:41641"),
					},
				},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// Unresolvable hostname (e.g. NXDOMAIN during LB provisioning) stays in Pending — no hard error,
			// reconciler will retry when the hostname comes online. Service still carries the eip-allocations
			// annotation so we know the resolution path was attempted (and not just skipped for being non-AWS).
			Name:    "unresolvable-hostname-stays-pending",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{
						Annotations: map[string]string{eipAllocationsAnnotation: "eipalloc-aaaa"},
					},
				},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "", "unresolvable.example.invalid"),
			},
			ExpectedServices:    []expectedService{{Name: "peerrelay-test-0"}},
			ExpectedReadyStatus: metav1.ConditionFalse,
			ExpectedReadyReason: peerrelay.ReasonEndpointsPending,
		},
		{
			// Without spec.aws the reconciler pins no subnet, so the AWS Load Balancer Controller spreads the NLB
			// over every zone it discovers and cross-zone is defaulted on to make all of those addresses reach the
			// pod. The hostname is still resolved and advertised: an NLB's addresses are fixed for its lifetime
			// whether or not an Elastic IP was supplied, so there is nothing to be gained by withholding the
			// endpoint. Replaces an older rule that only resolved when an EIP annotation was present, which left
			// this configuration permanently pending despite being perfectly reachable.
			Name:    "unpinned-nlb-resolves-and-enables-cross-zone",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "", "test-0.elb.amazonaws.com"),
				managedStatefulSet("test", 1, 1),
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						lbAttributesAnnotation: "load_balancing.cross_zone.enabled=true",
					},
					AbsentAnnotations: []string{eipAllocationsAnnotation, subnetsAnnotation},
				},
			},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "203.0.113.10", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// Cross-zone is defaulted on even alongside a pinned EIP. It is inert in that case, since pinning a
			// subnet leaves only one zone enabled on the load balancer, but applying it unconditionally keeps the
			// annotation set uniform across every replica.
			Name:    "pinned-eip-still-gets-cross-zone",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					AWS: &tsapi.PeerRelayAWS{
						ElasticIPs: []tsapi.PeerRelayAWSElasticIP{
							{AllocationID: "eipalloc-aaaa", SubnetID: "subnet-aaaa"},
						},
					},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						eipAllocationsAnnotation: "eipalloc-aaaa",
						subnetsAnnotation:        "subnet-aaaa",
						lbAttributesAnnotation:   "load_balancing.cross_zone.enabled=true",
					},
				},
			},
		},
		{
			// A user-supplied attributes value must survive untouched, including turning cross-zone back off.
			Name:    "user-attributes-annotation-is-not-overridden",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{
						Annotations: map[string]string{
							lbAttributesAnnotation: "load_balancing.cross_zone.enabled=false",
						},
					},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						lbAttributesAnnotation: "load_balancing.cross_zone.enabled=false",
					},
				},
			},
		},
		{
			// Mixed batch: one replica has a direct IP, another has only a hostname that resolves (with EIP
			// annotation propagated from the PeerRelay spec). Both should end up in status.endpoints.
			Name:    "mixed-ip-and-resolved-hostname",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Replicas: new(int32(2)),
					Service: &tsapi.PeerRelayService{
						Annotations: map[string]string{eipAllocationsAnnotation: "eipalloc-bbbb"},
					},
				},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "1.2.3.4", ""),
				managedServiceWithLB("test", 1, "", "test-1.elb.amazonaws.com"),
				managedStatefulSet("test", 2, 2),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}, {Name: "peerrelay-test-1"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "1.2.3.4", Port: 41641},
				{Replica: 1, Address: "203.0.113.11", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// A load balancer spanning several availability zones answers on one address per zone, and every one
			// of them reaches the replica. All are advertised so a peer can still get through when a zone is
			// unreachable, and so the user is not paying for addresses nothing uses. status.endpoints is keyed on
			// replica and address together, so one replica can hold several entries.
			Name:    "multi-az-lb-advertises-every-address",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "", "multi-az.elb.amazonaws.com"),
				managedStatefulSet("test", 1, 1),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "203.0.113.20", Port: 41641},
				{Replica: 0, Address: "203.0.113.30", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// Replica 0's load balancer spans two zones and contributes two entries, while replica 1 has no
			// address yet. There are as many entries as replicas, but only one replica is reachable, so the
			// PeerRelay must not report ready. Counting entries rather than replicas would let the multi-homed
			// replica mask the one that peers cannot reach at all.
			Name:    "multi-az-endpoints-do-not-mask-a-replica-without-one",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(2))},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "", "multi-az.elb.amazonaws.com"),
				managedService("test", 1),
				managedStatefulSet("test", 2, 2),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}, {Name: "peerrelay-test-1"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "203.0.113.20", Port: 41641},
				{Replica: 0, Address: "203.0.113.30", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionFalse,
			ExpectedReadyReason: peerrelay.ReasonEndpointsPending,
		},
		{
			// Mid-provisioning: some LBs have addresses, some don't yet. Only the ready ones show up.
			Name:    "endpoints-partial-when-lb-not-ready",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(3))},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "1.2.3.4", ""),
				managedService("test", 2),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}, {Name: "peerrelay-test-1"}, {Name: "peerrelay-test-2"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "1.2.3.4", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionFalse,
			ExpectedReadyReason: peerrelay.ReasonEndpointsPending,
		},
		{
			// spec.service.port drives the Service port and targetPort as well as the advertised endpoint port.
			// The external port and the container's listen port are always equal: the relay advertises
			// address:port to peers, so the load balancer must forward without rewriting the port.
			Name:    "custom-service-port",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{Port: new(uint16(3478))},
				},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "1.2.3.4", ""),
				managedStatefulSet("test", 1, 1),
			},
			ExpectedServices: []expectedService{
				{Name: "peerrelay-test-0", Port: 3478, Protocol: corev1.ProtocolUDP},
			},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "1.2.3.4", Port: 3478},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// spec.staticEndpoints supplements the LB-derived endpoints: every replica advertises the static
			// entries in addition to its own load balancer addresses.
			Name:    "static-endpoints-supplement-lb-endpoints",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Replicas:        new(int32(2)),
					StaticEndpoints: []string{"203.0.113.99:41641"},
				},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "1.2.3.4", ""),
				managedServiceWithLB("test", 1, "5.6.7.8", ""),
				managedStatefulSet("test", 2, 2),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}, {Name: "peerrelay-test-1"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "1.2.3.4", Port: 41641},
				{Replica: 0, Address: "203.0.113.99", Port: 41641},
				{Replica: 1, Address: "203.0.113.99", Port: 41641},
				{Replica: 1, Address: "5.6.7.8", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// A replica whose only endpoint comes from spec.staticEndpoints counts as addressed: the relay is
			// reachable there even though the cloud never handed its load balancer an address, e.g. an internal
			// LB behind a NAT gateway the user forwards themselves.
			Name:    "static-endpoints-count-as-addressed",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					StaticEndpoints: []string{"203.0.113.99:6969"},
				},
			},
			ExistingResources: []client.Object{
				managedService("test", 0),
				managedStatefulSet("test", 1, 1),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "203.0.113.99", Port: 6969},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// status.endpoints is keyed on replica and address, so an address may appear only once per replica.
			// When a static entry names an address the load balancer already provides, the static entry's port
			// wins: it is a deliberate user statement, e.g. an external DNAT rewrites the port.
			Name:    "static-endpoint-overrides-lb-port-on-same-address",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					StaticEndpoints: []string{"1.2.3.4:5000"},
				},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "1.2.3.4", ""),
				managedStatefulSet("test", 1, 1),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "1.2.3.4", Port: 5000},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// IPv6 static endpoints are advertised with the address in canonical (unbracketed) form.
			Name:    "ipv6-static-endpoint",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					StaticEndpoints: []string{"[2001:db8::1]:41641"},
				},
			},
			ExistingResources: []client.Object{
				managedService("test", 0),
				managedStatefulSet("test", 1, 1),
			},
			ExpectedServices: []expectedService{{Name: "peerrelay-test-0"}},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "2001:db8::1", Port: 41641},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// The whole chain for a non-default spec.service.port combined with spec.staticEndpoints: the listen
			// port lands in RelayServerPort, LB-derived endpoints carry the custom port while the static entry
			// keeps the port the user supplied (an external forward may rewrite it), and static entries reach
			// every replica's config, including one whose LB has no address yet.
			Name:    "custom-port-and-static-endpoints-reach-tailscaled-config",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Replicas:        new(int32(2)),
					Service:         &tsapi.PeerRelayService{Port: new(uint16(3478))},
					StaticEndpoints: []string{"203.0.113.99:6969"},
				},
			},
			ExistingResources: []client.Object{
				managedServiceWithLB("test", 0, "", "multi-az.elb.amazonaws.com"),
				managedService("test", 1),
				managedStatefulSet("test", 2, 2),
			},
			ExpectedServices: []expectedService{
				{Name: "peerrelay-test-0", Port: 3478, Protocol: corev1.ProtocolUDP},
				{Name: "peerrelay-test-1", Port: 3478, Protocol: corev1.ProtocolUDP},
			},
			ExpectedEndpoints: []tsapi.PeerRelayEndpoint{
				{Replica: 0, Address: "203.0.113.20", Port: 3478},
				{Replica: 0, Address: "203.0.113.30", Port: 3478},
				{Replica: 0, Address: "203.0.113.99", Port: 6969},
				{Replica: 1, Address: "203.0.113.99", Port: 6969},
			},
			ExpectedConfigs: map[string]expectedConfig{
				"peerrelay-test-0-config": {
					RelayServerPort: 3478,
					RelayServerStaticEndpoints: []netip.AddrPort{
						netip.MustParseAddrPort("203.0.113.20:3478"),
						netip.MustParseAddrPort("203.0.113.30:3478"),
						netip.MustParseAddrPort("203.0.113.99:6969"),
					},
				},
				"peerrelay-test-1-config": {
					RelayServerPort: 3478,
					RelayServerStaticEndpoints: []netip.AddrPort{
						netip.MustParseAddrPort("203.0.113.99:6969"),
					},
				},
			},
			ExpectedReadyStatus: metav1.ConditionTrue,
			ExpectedReadyReason: peerrelay.ReasonReady,
		},
		{
			// A malformed static endpoint trips the belt-and-braces check: the CRD Pattern only rejects obvious
			// junk at admission, and Go's netip.ParseAddrPort is the authoritative parser. The reconciler refuses
			// to create Services and surfaces StaticEndpointsInvalid so the user can fix the spec.
			Name:    "invalid-static-endpoint-blocks-reconcile",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					StaticEndpoints: []string{"nonsense"},
				},
			},
			ExpectStatefulSetGone: true,
			ExpectedReadyStatus:   metav1.ConditionFalse,
			ExpectedReadyReason:   peerrelay.ReasonStaticEndpointsInvalid,
		},
		{
			// Two static endpoints with the same address but different ports would silently overwrite each
			// other in status.endpoints (keyed on replica+address), so the reconciler rejects the spec instead
			// and surfaces StaticEndpointsInvalid.
			Name:    "duplicate-static-endpoint-address-blocks-reconcile",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					StaticEndpoints: []string{"203.0.113.99:41641", "203.0.113.99:41642"},
				},
			},
			ExpectStatefulSetGone: true,
			ExpectedReadyStatus:   metav1.ConditionFalse,
			ExpectedReadyReason:   peerrelay.ReasonStaticEndpointsInvalid,
		},
		{
			// spec.aws.elasticIPs fans out per-replica: each Service gets its OWN eip-allocations + subnets
			// annotations from the array. This is the HA path on AWS where every replica needs a distinct EIP.
			Name:    "aws-elasticips-fan-out-per-replica",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Replicas: new(int32(2)),
					AWS: &tsapi.PeerRelayAWS{
						ElasticIPs: []tsapi.PeerRelayAWSElasticIP{
							{AllocationID: "eipalloc-aaaa", SubnetID: "subnet-aaaa"},
							{AllocationID: "eipalloc-bbbb", SubnetID: "subnet-bbbb"},
						},
					},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						eipAllocationsAnnotation: "eipalloc-aaaa",
						subnetsAnnotation:        "subnet-aaaa",
					},
				},
				{
					Name: "peerrelay-test-1",
					Annotations: map[string]string{
						eipAllocationsAnnotation: "eipalloc-bbbb",
						subnetsAnnotation:        "subnet-bbbb",
					},
				},
			},
			ExpectStatefulSetSpec: &statefulSetSpec{Replicas: 2, Image: testProxyImage},
		},
		{
			// spec.aws.elasticIPs wins over any conflicting eip-allocations / subnets in spec.service.annotations.
			// Users get a single source of truth: whatever they put in per-replica config is what lands on the Service.
			Name:    "aws-elasticips-override-shared-annotations",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Service: &tsapi.PeerRelayService{
						Annotations: map[string]string{
							eipAllocationsAnnotation: "eipalloc-shared-wrong",
							subnetsAnnotation:        "subnet-shared-wrong",
						},
					},
					AWS: &tsapi.PeerRelayAWS{
						ElasticIPs: []tsapi.PeerRelayAWSElasticIP{
							{AllocationID: "eipalloc-perreplica", SubnetID: "subnet-perreplica"},
						},
					},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name: "peerrelay-test-0",
					Annotations: map[string]string{
						eipAllocationsAnnotation: "eipalloc-perreplica",
						subnetsAnnotation:        "subnet-perreplica",
					},
				},
			},
		},
		{
			Name:    "aws-elasticips-clears-eip-annotations",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
			},
			ExistingResources: []client.Object{
				&corev1.Service{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "peerrelay-test-0",
						Namespace: tailscaleNamespace,
						Labels: map[string]string{
							"tailscale.com/managed":              "true",
							"tailscale.com/parent-resource-type": "peerrelay",
							"tailscale.com/parent-resource":      "test",
							"tailscale.com/peer-relay-replica":   "0",
						},
						Annotations: map[string]string{
							eipAllocationsAnnotation: "eipalloc-stale",
							subnetsAnnotation:        "subnet-stale",
						},
					},
					Spec: corev1.ServiceSpec{
						Type: corev1.ServiceTypeLoadBalancer,
					},
				},
			},
			ExpectedServices: []expectedService{
				{
					Name:              "peerrelay-test-0",
					AbsentAnnotations: []string{eipAllocationsAnnotation, subnetsAnnotation},
				},
			},
		},
		{
			// Length mismatch trips the belt-and-braces check: reconciler refuses to create Services and surfaces
			// AWSConfigInvalid so the user can fix the spec. Nothing is created, existing state is preserved.
			Name:    "aws-elasticips-insufficient",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec: tsapi.PeerRelaySpec{
					Replicas: new(int32(2)),
					AWS: &tsapi.PeerRelayAWS{
						ElasticIPs: []tsapi.PeerRelayAWSElasticIP{
							{AllocationID: "eipalloc-aaaa", SubnetID: "subnet-aaaa"},
						},
					},
				},
			},
			ExpectStatefulSetGone: true,
			ExpectedReadyStatus:   metav1.ConditionFalse,
			ExpectedReadyReason:   peerrelay.ReasonAWSConfigInvalid,
		},
		{
			// Nothing is created until the ProxyClass is ready.
			Name:    "proxyclass-not-ready-blocks-reconcile",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{ProxyClass: "custom"},
			},
			ExistingResources: []client.Object{
				&tsapi.ProxyClass{ObjectMeta: metav1.ObjectMeta{Name: "custom"}},
			},
			ExpectStatefulSetGone: true,
			ExpectedReadyStatus:   metav1.ConditionFalse,
			ExpectedReadyReason:   peerrelay.ReasonProxyClassNotReady,
		},
		{
			// A ProxyClass that sets probes but turns their endpoints off is reported, not silently ignored.
			Name:    "proxyclass-probes-with-endpoints-off",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{ProxyClass: "custom"},
			},
			ExistingResources: []client.Object{
				&tsapi.ProxyClass{
					ObjectMeta: metav1.ObjectMeta{Name: "custom"},
					Spec: tsapi.ProxyClassSpec{
						StatefulSet: &tsapi.StatefulSet{
							Pod: &tsapi.Pod{
								TailscaleContainer: &tsapi.Container{
									Env:            []tsapi.Env{{Name: "TS_ENABLE_HEALTH_CHECK", Value: "false"}},
									ReadinessProbe: &tsapi.Probe{},
								},
							},
						},
					},
					Status: readyProxyClassStatus(),
				},
			},
			ExpectStatefulSetGone: true,
			ExpectedReadyStatus:   metav1.ConditionFalse,
			ExpectedReadyReason:   peerrelay.ReasonProxyClassInvalid,
		},
		{
			Name:    "deletion",
			Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}},
			PeerRelay: &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "test",
					Finalizers:        []string{"tailscale.com/finalizer"},
					DeletionTimestamp: new(metav1.Now()),
				},
				Spec: tsapi.PeerRelaySpec{Replicas: new(int32(2))},
			},
			ExistingResources: []client.Object{
				managedService("test", 0),
				managedService("test", 1),
				managedService("other", 0),
				managedConfigSecret("test", 0),
				managedConfigSecret("test", 1),
				&appsv1.StatefulSet{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "test",
						Namespace: tailscaleNamespace,
					},
				},
				&corev1.ServiceAccount{ObjectMeta: managedRBACMeta("test")},
				&rbacv1.Role{ObjectMeta: managedRBACMeta("test")},
				&rbacv1.RoleBinding{ObjectMeta: managedRBACMeta("test")},
			},
			ExpectedServices:      []expectedService{{Name: "peerrelay-other-0"}},
			ExpectPRDeleted:       true,
			ExpectStatefulSetGone: true,
		},
	}

	for _, tc := range tt {
		t.Run(tc.Name, func(t *testing.T) {
			builder := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
				WithStatusSubresource(&tsapi.PeerRelay{}, &appsv1.StatefulSet{}).
				WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor())
			if tc.PeerRelay != nil {
				builder = builder.WithObjects(tc.PeerRelay)
			}
			builder = builder.WithObjects(tc.ExistingResources...)

			fc := builder.Build()
			r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
				Client:             fc,
				TailscaleNamespace: tailscaleNamespace,
				ProxyImage:         testProxyImage,
				DefaultTags:        []string{"tag:test-peer-relay"},
				Clients:            reconcilertest.NewFakeClientProvider(reconcilertest.NewFakeClient()),
				Resolver:           testResolver,
				Logger:             logger.Sugar(),
			})

			res, err := r.Reconcile(t.Context(), tc.Request)
			if tc.ExpectsError && err == nil {
				t.Fatalf("expected error, got none")
			}
			if !tc.ExpectsError && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}

			// A ready PeerRelay is still revisited so load balancer addresses DNS publishes late are picked up,
			// while one that is not yet ready polls more eagerly.
			if tc.ExpectedReadyStatus == metav1.ConditionTrue && res.RequeueAfter != peerrelay.ReadyResyncInterval {
				t.Errorf("expected ready PeerRelay to requeue after %v, got %v", peerrelay.ReadyResyncInterval, res.RequeueAfter)
			}

			var svcs corev1.ServiceList
			if err = fc.List(t.Context(), &svcs, client.InNamespace(tailscaleNamespace)); err != nil {
				t.Fatal(err)
			}

			gotByName := make(map[string]corev1.Service, len(svcs.Items))
			gotNames := make([]string, 0, len(svcs.Items))
			for _, svc := range svcs.Items {
				gotByName[svc.Name] = svc
				gotNames = append(gotNames, svc.Name)
			}

			wantNames := make([]string, 0, len(tc.ExpectedServices))
			for _, want := range tc.ExpectedServices {
				wantNames = append(wantNames, want.Name)
			}

			slices.Sort(gotNames)
			slices.Sort(wantNames)
			if !slices.Equal(gotNames, wantNames) {
				t.Fatalf("expected services %v, got %v", wantNames, gotNames)
			}

			for _, want := range tc.ExpectedServices {
				assertService(t, want, new(gotByName[want.Name]))
			}

			if tc.PeerRelay == nil {
				return
			}

			var pr tsapi.PeerRelay
			err = fc.Get(t.Context(), types.NamespacedName{Name: tc.PeerRelay.Name}, &pr)
			switch {
			case tc.ExpectPRDeleted:
				if !apierrors.IsNotFound(err) {
					t.Fatalf("expected PeerRelay to be gone, got %v", err)
				}
			case err != nil:
				t.Fatalf("failed to refetch PeerRelay: %v", err)
			case tc.ExpectFinalizer:
				if !slices.Contains(pr.Finalizers, "tailscale.com/finalizer") {
					t.Errorf("expected finalizer to be set, got %v", pr.Finalizers)
				}
			}

			if !slices.Equal(pr.Status.Endpoints, tc.ExpectedEndpoints) {
				t.Errorf("expected status.endpoints %v, got %v", tc.ExpectedEndpoints, pr.Status.Endpoints)
			}

			if tc.ExpectedReadyStatus != "" || tc.ExpectedReadyReason != "" {
				cond := reconcilertest.Condition(t, pr.Status.Conditions, tsapi.PeerRelayReady)
				if tc.ExpectedReadyStatus != "" && cond.Status != tc.ExpectedReadyStatus {
					t.Errorf("expected PeerRelayReady status %s, got %q", tc.ExpectedReadyStatus, cond.Status)
				}
				if tc.ExpectedReadyReason != "" && cond.Reason != tc.ExpectedReadyReason {
					t.Errorf("expected PeerRelayReady reason %s, got %q", tc.ExpectedReadyReason, cond.Reason)
				}
			}

			assertStatefulSet(t, fc, tc.Request.Name, tc.ExpectStatefulSetSpec, tc.ExpectStatefulSetGone)
			configSecrets, stateSecrets := childSecretsFromServices(tc.Request.Name, tc.ExpectedServices)
			assertConfigSecrets(t, fc, tc.Request.Name, configSecrets)
			assertStateSecrets(t, fc, tc.Request.Name, stateSecrets)
			switch {
			case tc.ExpectPRDeleted:
				assertRBAC(t, fc, tc.Request.Name, nil, nil, true)
			case tc.ExpectStatefulSetSpec != nil:
				assertRBAC(t, fc, tc.Request.Name, stateSecrets, tc.ExpectPullSecrets, false)
			}

			for name, want := range tc.ExpectedConfigs {
				got := readTailscaledConfig(t, fc, name)
				if got.RelayServerPort == nil || *got.RelayServerPort != want.RelayServerPort {
					t.Errorf("config %q: expected RelayServerPort=%d, got %v", name, want.RelayServerPort, got.RelayServerPort)
				}
				if !slices.Equal(got.RelayServerStaticEndpoints, want.RelayServerStaticEndpoints) {
					t.Errorf("config %q: expected RelayServerStaticEndpoints=%v, got %v", name, want.RelayServerStaticEndpoints, got.RelayServerStaticEndpoints)
				}
			}
		})
	}
}

func assertStatefulSet(t *testing.T, fc client.Client, prName string, want *statefulSetSpec, gone bool) {
	t.Helper()

	stsName := "peerrelay-" + prName
	var ss appsv1.StatefulSet
	err := fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: stsName}, &ss)
	switch {
	case gone:
		if !apierrors.IsNotFound(err) {
			t.Errorf("expected StatefulSet %q to be absent, got err=%v", prName, err)
		}
		return
	case want == nil:
		return
	case err != nil:
		t.Fatalf("expected StatefulSet %q, got err %v", prName, err)
	}

	if got := ss.Spec.Template.Spec.ServiceAccountName; got != stsName {
		t.Errorf("expected StatefulSet ServiceAccountName %q, got %q", stsName, got)
	}

	if ss.Spec.Replicas == nil || *ss.Spec.Replicas != want.Replicas {
		got := "<nil>"
		if ss.Spec.Replicas != nil {
			got = fmt.Sprintf("%d", *ss.Spec.Replicas)
		}
		t.Errorf("expected StatefulSet replicas=%d, got %s", want.Replicas, got)
	}

	if want.Image != "" {
		if len(ss.Spec.Template.Spec.Containers) == 0 {
			t.Fatalf("StatefulSet template has no containers")
		}
		if ss.Spec.Template.Spec.Containers[0].Image != want.Image {
			t.Errorf("expected container image %q, got %q", want.Image, ss.Spec.Template.Spec.Containers[0].Image)
		}
	}

	if len(ss.Spec.Template.Spec.Containers) == 0 {
		return
	}
	c := ss.Spec.Template.Spec.Containers[0]

	// The load balancer health checks /healthz rather than the UDP port it forwards, so containerboot has to be
	// serving it and the port has to be declared for the check to have anything to talk to.
	if !slices.ContainsFunc(c.Env, func(e corev1.EnvVar) bool {
		return e.Name == "TS_ENABLE_HEALTH_CHECK" && e.Value == "true"
	}) {
		t.Errorf("expected TS_ENABLE_HEALTH_CHECK=true on the tailscaled container, got env %v", c.Env)
	}

	if !slices.ContainsFunc(c.Ports, func(p corev1.ContainerPort) bool {
		return p.ContainerPort == 9002 && p.Protocol == corev1.ProtocolTCP
	}) {
		t.Errorf("expected container to declare TCP port 9002 for the health check, got ports %v", c.Ports)
	}

	// The relay server needs NET_ADMIN to force-set its UDP socket buffer sizes.
	if !hasCapability(c, "NET_ADMIN") {
		t.Errorf("expected container to add the NET_ADMIN capability, got security context %+v", c.SecurityContext)
	}
}

// assertRBAC checks that the PeerRelay named prName has a ServiceAccount with pullSecrets bound to a Role that can
// only reach stateSecrets, or, if gone is true, that all three are absent.
func assertRBAC(t *testing.T, fc client.Client, prName string, stateSecrets []string, pullSecrets []corev1.LocalObjectReference, gone bool) {
	t.Helper()

	name := "peerrelay-" + prName
	key := types.NamespacedName{Namespace: tailscaleNamespace, Name: name}
	sa := &corev1.ServiceAccount{}
	role := &rbacv1.Role{}
	rb := &rbacv1.RoleBinding{}
	if gone {
		for _, obj := range []client.Object{sa, role, rb} {
			if err := fc.Get(t.Context(), key, obj); !apierrors.IsNotFound(err) {
				t.Errorf("expected %T %q to be absent, got err=%v", obj, name, err)
			}
		}
		return
	}

	for _, obj := range []client.Object{sa, role, rb} {
		if err := fc.Get(t.Context(), key, obj); err != nil {
			t.Fatalf("expected %T %q, got err %v", obj, name, err)
		}
	}

	if diff := cmp.Diff(pullSecrets, sa.ImagePullSecrets); diff != "" {
		t.Errorf("ServiceAccount imagePullSecrets mismatch (-want +got):\n%s", diff)
	}

	wantSubjects := []rbacv1.Subject{{Kind: "ServiceAccount", Name: name, Namespace: tailscaleNamespace}}
	if diff := cmp.Diff(wantSubjects, rb.Subjects); diff != "" {
		t.Errorf("RoleBinding subjects mismatch (-want +got):\n%s", diff)
	}
	if rb.RoleRef.Kind != "Role" || rb.RoleRef.Name != name {
		t.Errorf("expected RoleBinding to reference Role %q, got %+v", name, rb.RoleRef)
	}

	var wantRules []rbacv1.PolicyRule
	if len(stateSecrets) > 0 {
		wantRules = append(wantRules, rbacv1.PolicyRule{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			Verbs:         []string{"get", "patch", "update"},
			ResourceNames: stateSecrets,
		})
	}
	wantRules = append(wantRules, rbacv1.PolicyRule{
		APIGroups: []string{""},
		Resources: []string{"events"},
		Verbs:     []string{"create", "patch", "get"},
	})
	if diff := cmp.Diff(wantRules, role.Rules); diff != "" {
		t.Errorf("Role rules mismatch (-want +got):\n%s", diff)
	}
}

func hasCapability(c corev1.Container, capability corev1.Capability) bool {
	if c.SecurityContext == nil || c.SecurityContext.Capabilities == nil {
		return false
	}
	return slices.Contains(c.SecurityContext.Capabilities.Add, capability)
}

func assertConfigSecrets(t *testing.T, fc client.Client, prName string, want []string) {
	t.Helper()
	assertSecretsForType(t, fc, prName, "config", "config Secrets", want)
}

func assertStateSecrets(t *testing.T, fc client.Client, prName string, want []string) {
	t.Helper()
	assertSecretsForType(t, fc, prName, "state", "state Secrets", want)
}

// childSecretsFromServices derives the expected config and state Secret names for the PeerRelay named prName from the
// list of expected Services. Because the reconciler creates one config Secret (named <svc>-config) and one state
// Secret (named <svc>) per Service, spelling those out separately in every test case is redundant.
func childSecretsFromServices(prName string, services []expectedService) (configs, states []string) {
	prefix := "peerrelay-" + prName + "-"
	for _, s := range services {
		if !strings.HasPrefix(s.Name, prefix) {
			continue
		}
		configs = append(configs, s.Name+"-config")
		states = append(states, s.Name)
	}
	return configs, states
}

func assertSecretsForType(t *testing.T, fc client.Client, prName, secretType, label string, want []string) {
	t.Helper()

	var list corev1.SecretList
	if err := fc.List(t.Context(), &list, client.InNamespace(tailscaleNamespace), client.MatchingLabels(map[string]string{
		"tailscale.com/parent-resource-type": "peerrelay",
		"tailscale.com/parent-resource":      prName,
		"tailscale.com/secret-type":          secretType,
	})); err != nil {
		t.Fatal(err)
	}

	got := make([]string, 0, len(list.Items))
	for _, s := range list.Items {
		got = append(got, s.Name)
	}

	slices.Sort(got)
	sortedWant := slices.Clone(want)
	slices.Sort(sortedWant)

	if !slices.Equal(got, sortedWant) {
		t.Errorf("expected %s %v, got %v", label, sortedWant, got)
	}
}

func assertService(t *testing.T, want expectedService, got *corev1.Service) {
	t.Helper()

	if want.Type != "" && got.Spec.Type != want.Type {
		t.Errorf("Service %q: expected type %q, got %q", want.Name, want.Type, got.Spec.Type)
	}

	if want.IPFamilyPolicy != nil {
		if got.Spec.IPFamilyPolicy == nil || *got.Spec.IPFamilyPolicy != *want.IPFamilyPolicy {
			t.Errorf("Service %q: expected ipFamilyPolicy %v, got %v", want.Name, *want.IPFamilyPolicy, got.Spec.IPFamilyPolicy)
		}
	}
	if want.IPFamilies != nil && !slices.Equal(got.Spec.IPFamilies, want.IPFamilies) {
		t.Errorf("Service %q: expected ipFamilies %v, got %v", want.Name, want.IPFamilies, got.Spec.IPFamilies)
	}

	if want.Port != 0 || want.Protocol != "" || want.NodePort != 0 {
		if len(got.Spec.Ports) != 1 {
			t.Fatalf("Service %q: expected exactly one port, got %d", want.Name, len(got.Spec.Ports))
		}
		if want.Protocol != "" && got.Spec.Ports[0].Protocol != want.Protocol {
			t.Errorf("Service %q: expected protocol %q, got %q", want.Name, want.Protocol, got.Spec.Ports[0].Protocol)
		}
		if want.Port != 0 && got.Spec.Ports[0].Port != want.Port {
			t.Errorf("Service %q: expected port %d, got %d", want.Name, want.Port, got.Spec.Ports[0].Port)
		}
		// The externally exposed port and the port the container listens on must always be equal: the relay
		// advertises address:port to peers, so the load balancer must forward without rewriting the port.
		if want.Port != 0 && got.Spec.Ports[0].TargetPort.IntValue() != int(want.Port) {
			t.Errorf("Service %q: expected targetPort %d, got %v", want.Name, want.Port, got.Spec.Ports[0].TargetPort)
		}
		if want.NodePort != 0 && got.Spec.Ports[0].NodePort != want.NodePort {
			t.Errorf("Service %q: expected nodePort %d, got %d", want.Name, want.NodePort, got.Spec.Ports[0].NodePort)
		}
	}

	for k, v := range want.Selector {
		if gotV := got.Spec.Selector[k]; gotV != v {
			t.Errorf("Service %q: expected selector %q=%q, got %q", want.Name, k, v, gotV)
		}
	}

	for k, v := range want.Labels {
		if gotV := got.Labels[k]; gotV != v {
			t.Errorf("Service %q: expected label %q=%q, got %q", want.Name, k, v, gotV)
		}
	}

	for _, k := range want.AbsentLabels {
		if v, ok := got.Labels[k]; ok {
			t.Errorf("Service %q: expected label %q to be absent, got %q", want.Name, k, v)
		}
	}

	for k, v := range want.Annotations {
		if gotV := got.Annotations[k]; gotV != v {
			t.Errorf("Service %q: expected annotation %q=%q, got %q", want.Name, k, v, gotV)
		}
	}

	for _, k := range want.AbsentAnnotations {
		if v, ok := got.Annotations[k]; ok {
			t.Errorf("Service %q: expected annotation %q to be absent, got %q", want.Name, k, v)
		}
	}
}

func managedService(prName string, idx int) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("peerrelay-%s-%d", prName, idx),
			Namespace: tailscaleNamespace,
			Labels: map[string]string{
				"tailscale.com/managed":              "true",
				"tailscale.com/parent-resource-type": "peerrelay",
				"tailscale.com/parent-resource":      prName,
				"tailscale.com/peer-relay-replica":   fmt.Sprintf("%d", idx),
			},
		},
		Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
	}
}

func managedServiceWithLB(prName string, idx int, ip, hostname string) *corev1.Service {
	svc := managedService(prName, idx)
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: ip, Hostname: hostname}}
	return svc
}

const (
	eipAllocationsAnnotation = "service.beta.kubernetes.io/aws-load-balancer-eip-allocations"
	subnetsAnnotation        = "service.beta.kubernetes.io/aws-load-balancer-subnets"
	lbAttributesAnnotation   = "service.beta.kubernetes.io/aws-load-balancer-attributes"
	ipAddressTypeAnnotation  = "service.beta.kubernetes.io/aws-load-balancer-ip-address-type"
	ipv6SourceNATAnnotation  = "service.beta.kubernetes.io/aws-load-balancer-enable-prefix-for-ipv6-source-nat"
)

func managedStatefulSet(prName string, replicas, ready int32) *appsv1.StatefulSet {
	labels := map[string]string{
		"tailscale.com/managed":              "true",
		"tailscale.com/parent-resource-type": "peerrelay",
		"tailscale.com/parent-resource":      prName,
	}
	stsName := "peerrelay-" + prName
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      stsName,
			Namespace: tailscaleNamespace,
			Labels:    labels,
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    &replicas,
			ServiceName: stsName,
			Selector:    &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec:       corev1.PodSpec{},
			},
		},
		Status: appsv1.StatefulSetStatus{ReadyReplicas: ready},
	}
}

// managedRBACMeta returns the ObjectMeta of the ServiceAccount, Role and RoleBinding for the PeerRelay named prName.
func managedRBACMeta(prName string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:      "peerrelay-" + prName,
		Namespace: tailscaleNamespace,
		Labels: map[string]string{
			"tailscale.com/managed":              "true",
			"tailscale.com/parent-resource-type": "peerrelay",
			"tailscale.com/parent-resource":      prName,
		},
	}
}

func managedConfigSecret(prName string, idx int) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("peerrelay-%s-%d-config", prName, idx),
			Namespace: tailscaleNamespace,
			Labels: map[string]string{
				"tailscale.com/managed":              "true",
				"tailscale.com/parent-resource-type": "peerrelay",
				"tailscale.com/parent-resource":      prName,
				"tailscale.com/peer-relay-replica":   fmt.Sprintf("%d", idx),
			},
		},
	}
}

func TestReconciler_TailscaledConfig(t *testing.T) {
	t.Parallel()

	logger, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}

	pr := &tsapi.PeerRelay{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(2))},
	}

	fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
		WithStatusSubresource(&tsapi.PeerRelay{}).
		WithObjects(
			pr,
			managedServiceWithLB("test", 0, "", "multi-az.elb.amazonaws.com"),
			managedService("test", 1),
		).
		Build()

	const testLoginURL = "https://control.example.test"
	r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
		Client:             fc,
		TailscaleNamespace: tailscaleNamespace,
		ProxyImage:         testProxyImage,
		DefaultTags:        []string{"tag:test-peer-relay"},
		Clients:            reconcilertest.NewFakeClientProvider(reconcilertest.NewFakeClient(reconcilertest.WithLoginURL(testLoginURL))),
		Resolver:           testResolver,
		Logger:             logger.Sugar(),
	})

	if _, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
		t.Fatal(err)
	}

	got0 := readTailscaledConfig(t, fc, "peerrelay-test-0-config")
	if got0.RelayServerPort == nil || *got0.RelayServerPort != 41641 {
		t.Errorf("replica 0: expected RelayServerPort=41641, got %v", got0.RelayServerPort)
	}
	// The load balancer spans two availability zones, so both of its addresses must reach the config in sorted
	// order. This is what makes the extra addresses worth paying for, rather than provisioned and unused.
	wantEndpoints := []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.20:41641"),
		netip.MustParseAddrPort("203.0.113.30:41641"),
	}
	if !slices.Equal(got0.RelayServerStaticEndpoints, wantEndpoints) {
		t.Errorf("replica 0: expected RelayServerStaticEndpoints=%v, got %v", wantEndpoints, got0.RelayServerStaticEndpoints)
	}
	if got0.Hostname == nil || *got0.Hostname != "test-0" {
		t.Errorf("replica 0: expected hostname=test-0, got %v", got0.Hostname)
	}
	if got0.ServerURL == nil || *got0.ServerURL != testLoginURL {
		t.Errorf("replica 0: expected ServerURL=%q, got %v", testLoginURL, got0.ServerURL)
	}

	got1 := readTailscaledConfig(t, fc, "peerrelay-test-1-config")
	if got1.RelayServerPort == nil || *got1.RelayServerPort != 41641 {
		t.Errorf("replica 1: expected RelayServerPort=41641, got %v", got1.RelayServerPort)
	}
	// Replica 1's LB has not been provisioned yet, so no static endpoints.
	if len(got1.RelayServerStaticEndpoints) != 0 {
		t.Errorf("replica 1: expected no RelayServerStaticEndpoints, got %v", got1.RelayServerStaticEndpoints)
	}
	if got1.ServerURL == nil || *got1.ServerURL != testLoginURL {
		t.Errorf("replica 1: expected ServerURL=%q, got %v", testLoginURL, got1.ServerURL)
	}

}

// A relay pod still on an older proxy image, during an operator upgrade, must
// keep finding the config file for the capability version it runs: the config
// Secret is server-side applied, and containerboot loads the newest file no
// newer than its own version.
func TestReconciler_TailscaledConfigKeepsRunningCapVer(t *testing.T) {
	t.Parallel()

	logger, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}

	current := tailcfg.CurrentCapabilityVersion
	tests := []struct {
		name          string
		runningCapVer string // tailscale_capver in the replica's state Secret; "" for none
		wantFiles     []tailcfg.CapabilityVersion
	}{
		{name: "no-state-yet", wantFiles: []tailcfg.CapabilityVersion{current}},
		{name: "older-proxy", runningCapVer: "148", wantFiles: []tailcfg.CapabilityVersion{148, current}},
		{name: "current-proxy", runningCapVer: strconv.Itoa(int(current)), wantFiles: []tailcfg.CapabilityVersion{current}},
		{name: "newer-proxy", runningCapVer: strconv.Itoa(int(current) + 1), wantFiles: []tailcfg.CapabilityVersion{current}},
		{name: "older-than-peerrelay", runningCapVer: "130", wantFiles: []tailcfg.CapabilityVersion{current}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pr := &tsapi.PeerRelay{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(1))},
			}
			objs := []client.Object{pr, managedService("test", 0)}

			fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(keepUnappliedSecretData()).
				WithStatusSubresource(&tsapi.PeerRelay{}).
				WithObjects(objs...).
				Build()

			r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
				Client:             fc,
				TailscaleNamespace: tailscaleNamespace,
				ProxyImage:         testProxyImage,
				DefaultTags:        []string{"tag:test-peer-relay"},
				Clients:            reconcilertest.NewFakeClientProvider(reconcilertest.NewFakeClient()),
				Resolver:           testResolver,
				Logger:             logger.Sugar(),
			})
			req := reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}
			if _, err := r.Reconcile(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			if tt.runningCapVer != "" {
				// The pod reports its version in the state Secret once it runs.
				var state corev1.Secret
				if err := fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: "peerrelay-test-0"}, &state); err != nil {
					t.Fatal(err)
				}
				state.Data = map[string][]byte{kubetypes.KeyCapVer: []byte(tt.runningCapVer)}
				if err := fc.Update(t.Context(), &state); err != nil {
					t.Fatal(err)
				}
				if _, err := r.Reconcile(t.Context(), req); err != nil {
					t.Fatal(err)
				}
			}

			var secret corev1.Secret
			if err := fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: "peerrelay-test-0-config"}, &secret); err != nil {
				t.Fatal(err)
			}
			var got []tailcfg.CapabilityVersion
			for file := range secret.Data {
				cv, err := kubeutils.CapVerFromFileName(file)
				if err != nil {
					t.Fatalf("file %q is not a versioned config file: %v", file, err)
				}
				got = append(got, cv)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.wantFiles) {
				t.Errorf("config files for capability versions %v, want %v", got, tt.wantFiles)
			}
			want := secret.Data[kubeutils.TailscaledConfigFileName(current)]
			for file, body := range secret.Data {
				if !bytes.Equal(body, want) {
					t.Errorf("file %q differs from the current version's config", file)
				}
			}
		})
	}
}

// keepUnappliedSecretData is ApplyPatchInterceptor, except that a Secret keeps
// the data keys the apply does not set, as server-side apply leaves fields owned
// by another manager (here the proxy pod writing its state Secret).
func keepUnappliedSecretData() interceptor.Funcs {
	apply := reconcilertest.ApplyPatchInterceptor()
	return interceptor.Funcs{
		Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if secret, ok := obj.(*corev1.Secret); ok && patch.Type() == types.ApplyPatchType {
				var existing corev1.Secret
				if err := cl.Get(ctx, client.ObjectKeyFromObject(obj), &existing); err == nil {
					for k, v := range existing.Data {
						if _, set := secret.Data[k]; !set && secret.Labels[kubetypes.LabelSecretType] != kubetypes.LabelSecretTypeConfig {
							if secret.Data == nil {
								secret.Data = map[string][]byte{}
							}
							secret.Data[k] = v
						}
					}
				}
			}
			return apply.Patch(ctx, cl, obj, patch, opts...)
		},
	}
}

func readTailscaledConfig(t *testing.T, fc client.Client, secretName string) ipn.ConfigVAlpha {
	t.Helper()

	var secret corev1.Secret
	if err := fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: secretName}, &secret); err != nil {
		t.Fatalf("failed to get config Secret %q: %v", secretName, err)
	}

	name := kubeutils.TailscaledConfigFileName(tailcfg.CurrentCapabilityVersion)
	body, ok := secret.Data[name]
	if !ok {
		t.Fatalf("config Secret %q has no file %q", secretName, name)
	}
	var conf ipn.ConfigVAlpha
	if err := json.Unmarshal(body, &conf); err != nil {
		t.Fatalf("failed to unmarshal config file %q from Secret %q: %v", name, secretName, err)
	}

	return conf
}

func TestReconciler_AuthKey_Lifecycle(t *testing.T) {
	t.Parallel()

	logger, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("mints-key-on-first-reconcile", func(t *testing.T) {
		pr := &tsapi.PeerRelay{ObjectMeta: metav1.ObjectMeta{Name: "test"}}
		fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
			WithStatusSubresource(&tsapi.PeerRelay{}).
			WithObjects(pr).
			Build()

		tsc := reconcilertest.NewFakeClient(reconcilertest.WithAuthKeys("tskey-abc"))
		r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
			Client:             fc,
			TailscaleNamespace: tailscaleNamespace,
			ProxyImage:         testProxyImage,
			DefaultTags:        []string{"tag:k8s-peer-relay"},
			Clients:            reconcilertest.NewFakeClientProvider(tsc),
			Resolver:           testResolver,
			Logger:             logger.Sugar(),
		})

		if _, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
			t.Fatal(err)
		}

		calls := tsc.CreateAuthKeyCalls()
		if len(calls) != 1 {
			t.Fatalf("expected 1 CreateAuthKey call, got %d", len(calls))
		}
		gotTags := calls[0].Capabilities.Devices.Create.Tags
		if !slices.Equal(gotTags, []string{"tag:k8s-peer-relay"}) {
			t.Errorf("expected default tags, got %v", gotTags)
		}

		conf := readTailscaledConfig(t, fc, "peerrelay-test-0-config")
		if conf.AuthKey == nil || *conf.AuthKey != "tskey-abc" {
			t.Errorf("expected AuthKey=tskey-abc in config, got %v", conf.AuthKey)
		}
	})

	t.Run("reuses-existing-key-across-reconciles", func(t *testing.T) {
		pr := &tsapi.PeerRelay{ObjectMeta: metav1.ObjectMeta{Name: "test"}}
		fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
			WithStatusSubresource(&tsapi.PeerRelay{}).
			WithObjects(pr).
			Build()

		tsc := reconcilertest.NewFakeClient(reconcilertest.WithAuthKeys("tskey-first", "tskey-second"))
		r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
			Client:             fc,
			TailscaleNamespace: tailscaleNamespace,
			ProxyImage:         testProxyImage,
			DefaultTags:        []string{"tag:k8s-peer-relay"},
			Clients:            reconcilertest.NewFakeClientProvider(tsc),
			Resolver:           testResolver,
			Logger:             logger.Sugar(),
		})

		if _, err = r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
			t.Fatal(err)
		}
		if _, err = r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
			t.Fatal(err)
		}

		if got := len(tsc.CreateAuthKeyCalls()); got != 1 {
			t.Errorf("expected 1 CreateAuthKey call across two reconciles, got %d", got)
		}

		conf := readTailscaledConfig(t, fc, "peerrelay-test-0-config")
		if conf.AuthKey == nil || *conf.AuthKey != "tskey-first" {
			t.Errorf("expected AuthKey preserved as tskey-first, got %v", conf.AuthKey)
		}
	})

	t.Run("uses-peer-relay-specific-tags", func(t *testing.T) {
		pr := &tsapi.PeerRelay{
			ObjectMeta: metav1.ObjectMeta{Name: "test"},
			Spec:       tsapi.PeerRelaySpec{Tags: tsapi.Tags{"tag:custom"}},
		}

		fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
			WithStatusSubresource(&tsapi.PeerRelay{}).
			WithObjects(pr).
			Build()

		tsc := reconcilertest.NewFakeClient()

		r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
			Client:             fc,
			TailscaleNamespace: tailscaleNamespace,
			ProxyImage:         testProxyImage,
			DefaultTags:        []string{"tag:k8s-peer-relay"},
			Clients:            reconcilertest.NewFakeClientProvider(tsc),
			Resolver:           testResolver,
			Logger:             logger.Sugar(),
		})

		if _, err = r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
			t.Fatal(err)
		}

		calls := tsc.CreateAuthKeyCalls()
		if len(calls) != 1 {
			t.Fatalf("expected 1 CreateAuthKey call, got %d", len(calls))
		}
		gotTags := calls[0].Capabilities.Devices.Create.Tags
		if !slices.Equal(gotTags, []string{"tag:custom"}) {
			t.Errorf("expected pr-specific tags, got %v", gotTags)
		}
	})
}

func TestReconciler_DeletesTailnetDevices(t *testing.T) {
	t.Parallel()

	logger, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}

	// stateSecret seeds a Secret shaped like the ones the reconciler pre-creates: parent-resource labels + the
	// tailscale.com/secret-type=state marker, containing (optionally) a device_id entry as if tailscaled had
	// written it.
	stateSecret := func(prName, name string, idx int32, deviceID string) *corev1.Secret {
		labels := map[string]string{
			"tailscale.com/managed":              "true",
			"tailscale.com/parent-resource-type": "peerrelay",
			"tailscale.com/parent-resource":      prName,
			"tailscale.com/peer-relay-replica":   fmt.Sprintf("%d", idx),
			"tailscale.com/secret-type":          "state",
		}
		s := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: tailscaleNamespace, Labels: labels},
		}
		if deviceID != "" {
			s.Data = map[string][]byte{"device_id": []byte(deviceID)}
		}
		return s
	}

	t.Run("full-delete-removes-all-devices-and-state-secrets", func(t *testing.T) {
		pr := &tsapi.PeerRelay{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "test",
				Finalizers:        []string{"tailscale.com/finalizer"},
				DeletionTimestamp: new(metav1.Now()),
			},
			Spec: tsapi.PeerRelaySpec{Replicas: new(int32(3))},
		}

		// Replica 2 registered with control but never reported its device ID.
		mk := key.NewMachine()
		mkText, err := mk.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		unreported := stateSecret("test", "peerrelay-test-2", 2, "")
		unreported.Data = map[string][]byte{string(ipn.MachineKeyStateKey): mkText}

		fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
			WithStatusSubresource(&tsapi.PeerRelay{}, &appsv1.StatefulSet{}).
			WithObjects(
				pr,
				stateSecret("test", "peerrelay-test-0", 0, "device-aaa"),
				stateSecret("test", "peerrelay-test-1", 1, ""), // pod never registered , no device_id
				unreported,
				stateSecret("other", "peerrelay-other-0", 0, "device-should-not-touch"),
			).
			Build()

		tsc := reconcilertest.NewFakeClient()
		tsc.SetDevices(
			tailscaleclient.Device{NodeID: "device-bbb", MachineKey: mk.Public().String()},
			tailscaleclient.Device{NodeID: "device-other", MachineKey: key.NewMachine().Public().String()},
		)
		r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
			Client:             fc,
			TailscaleNamespace: tailscaleNamespace,
			ProxyImage:         testProxyImage,
			DefaultTags:        []string{"tag:test-peer-relay"},
			Clients:            reconcilertest.NewFakeClientProvider(tsc),
			Resolver:           testResolver,
			Logger:             logger.Sugar(),
		})

		if _, err = r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
			t.Fatal(err)
		}

		got := tsc.DeviceDeletes()
		slices.Sort(got)
		if want := []string{"device-aaa", "device-bbb"}; !slices.Equal(got, want) {
			t.Errorf("expected Devices().Delete calls %v, got %v", want, got)
		}

		// Our state Secrets should be gone; the unrelated PeerRelay's state Secret should still be present.
		for _, name := range []string{"peerrelay-test-0", "peerrelay-test-1", "peerrelay-test-2"} {
			var s corev1.Secret
			if err = fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: name}, &s); !apierrors.IsNotFound(err) {
				t.Errorf("expected state Secret %q gone, got err=%v", name, err)
			}
		}
		var other corev1.Secret
		if err = fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: "peerrelay-other-0"}, &other); err != nil {
			t.Errorf("unexpected: state Secret for other PeerRelay was removed: %v", err)
		}
	})

	t.Run("scale-down-removes-devices-for-removed-replicas-only", func(t *testing.T) {
		pr := &tsapi.PeerRelay{
			ObjectMeta: metav1.ObjectMeta{Name: "test"},
			Spec:       tsapi.PeerRelaySpec{Replicas: new(int32(1))},
		}

		fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
			WithStatusSubresource(&tsapi.PeerRelay{}, &appsv1.StatefulSet{}).
			WithObjects(
				pr,
				stateSecret("test", "peerrelay-test-0", 0, "device-still-here"),
				stateSecret("test", "peerrelay-test-1", 1, "device-scaled-away-1"),
				stateSecret("test", "peerrelay-test-2", 2, "device-scaled-away-2"),
			).
			Build()

		tsc := reconcilertest.NewFakeClient()
		r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
			Client:             fc,
			TailscaleNamespace: tailscaleNamespace,
			ProxyImage:         testProxyImage,
			DefaultTags:        []string{"tag:test-peer-relay"},
			Clients:            reconcilertest.NewFakeClientProvider(tsc),
			Resolver:           testResolver,
			Logger:             logger.Sugar(),
		})

		if _, err = r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
			t.Fatal(err)
		}

		got := tsc.DeviceDeletes()
		slices.Sort(got)
		want := []string{"device-scaled-away-1", "device-scaled-away-2"}
		if !slices.Equal(got, want) {
			t.Errorf("expected Devices().Delete calls %v, got %v", want, got)
		}

		var kept corev1.Secret
		if err = fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: "peerrelay-test-0"}, &kept); err != nil {
			t.Errorf("expected replica 0 state Secret preserved: %v", err)
		}

		for _, name := range []string{"peerrelay-test-1", "peerrelay-test-2"} {
			var s corev1.Secret
			if err = fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: name}, &s); !apierrors.IsNotFound(err) {
				t.Errorf("expected state Secret %q gone after scale-down, got err=%v", name, err)
			}
		}
	})
}

func TestReconciler_TailnetUnavailable(t *testing.T) {
	t.Parallel()

	logger, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}

	pr := &tsapi.PeerRelay{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec:       tsapi.PeerRelaySpec{Tailnet: "missing"},
	}

	fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
		WithStatusSubresource(&tsapi.PeerRelay{}).
		WithObjects(pr).
		Build()

	r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
		Client:             fc,
		TailscaleNamespace: tailscaleNamespace,
		ProxyImage:         testProxyImage,
		DefaultTags:        []string{"tag:test-peer-relay"},
		Clients:            reconcilertest.NewFailingClientProvider(errors.New("tailnet missing: not ready")),
		Resolver:           testResolver,
		Logger:             logger.Sugar(),
	})

	if _, err = r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err == nil {
		t.Fatal("expected reconcile to return the tailnet resolver error, got nil")
	}

	var got tsapi.PeerRelay
	if err = fc.Get(t.Context(), types.NamespacedName{Name: "test"}, &got); err != nil {
		t.Fatal(err)
	}

	reconcilertest.ExpectConditionStatus(t, got.Status.Conditions, tsapi.PeerRelayReady,
		metav1.ConditionFalse, peerrelay.ReasonTailnetUnavailable)

	cond := reconcilertest.Condition(t, got.Status.Conditions, tsapi.PeerRelayReady)
	if !strings.Contains(cond.Message, "not ready") {
		t.Errorf("expected condition message to include resolver error, got %q", cond.Message)
	}

	var svcs corev1.ServiceList
	if err = fc.List(t.Context(), &svcs, client.InNamespace(tailscaleNamespace)); err != nil {
		t.Fatal(err)
	}
	if len(svcs.Items) != 0 {
		t.Errorf("expected no Services created while tailnet is unavailable, got %d", len(svcs.Items))
	}
}

func TestReconciler_AppliesProxyClass(t *testing.T) {
	t.Parallel()

	logger, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}

	pr := &tsapi.PeerRelay{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec:       tsapi.PeerRelaySpec{ProxyClass: "custom"},
	}

	pc := &tsapi.ProxyClass{
		ObjectMeta: metav1.ObjectMeta{Name: "custom"},
		Spec: tsapi.ProxyClassSpec{
			StatefulSet: &tsapi.StatefulSet{
				Labels: tsapi.Labels{
					"team":                          "networking",
					"tailscale.com/parent-resource": "hijack-attempt", // must NOT overwrite reconciler-managed value
				},
				Annotations: map[string]string{"observability.example.com/scrape": "true"},
				Pod: &tsapi.Pod{
					NodeSelector: map[string]string{"pool": "peer-relays"},
					TailscaleContainer: &tsapi.Container{
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")},
							Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")},
						},
						Env: []tsapi.Env{{Name: "TS_DEBUG_FIREWALL_MODE", Value: "auto"}},
					},
				},
			},
		},
		Status: readyProxyClassStatus(),
	}

	fc := reconcilertest.NewClientBuilder().WithInterceptorFuncs(reconcilertest.ApplyPatchInterceptor()).
		WithStatusSubresource(&tsapi.PeerRelay{}, &appsv1.StatefulSet{}).
		WithObjects(pr, pc).
		Build()

	r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
		Client:             fc,
		TailscaleNamespace: tailscaleNamespace,
		ProxyImage:         testProxyImage,
		DefaultTags:        []string{"tag:test-peer-relay"},
		Clients:            reconcilertest.NewFakeClientProvider(reconcilertest.NewFakeClient()),
		Resolver:           testResolver,
		Logger:             logger.Sugar(),
	})

	if _, err = r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
		t.Fatal(err)
	}

	var ss appsv1.StatefulSet
	if err = fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: "peerrelay-test"}, &ss); err != nil {
		t.Fatal(err)
	}

	if got := ss.Labels["team"]; got != "networking" {
		t.Errorf("expected StatefulSet label team=networking, got %q", got)
	}

	if got := ss.Labels["tailscale.com/parent-resource"]; got != "test" {
		t.Errorf("expected reconciler-managed parent-resource label preserved as %q, got %q", "test", got)
	}

	if got := ss.Annotations["observability.example.com/scrape"]; got != "true" {
		t.Errorf("expected StatefulSet annotation scrape=true, got %q", got)
	}

	if got := ss.Spec.Template.Spec.NodeSelector["pool"]; got != "peer-relays" {
		t.Errorf("expected Pod nodeSelector pool=peer-relays, got %q", got)
	}

	if len(ss.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("expected 1 container, got %d", len(ss.Spec.Template.Spec.Containers))
	}

	c := ss.Spec.Template.Spec.Containers[0]
	if got, want := c.Resources.Requests[corev1.ResourceCPU], resource.MustParse("100m"); !got.Equal(want) {
		t.Errorf("expected container CPU request %s, got %s", want.String(), got.String())
	}

	if got, want := c.Resources.Limits[corev1.ResourceMemory], resource.MustParse("256Mi"); !got.Equal(want) {
		t.Errorf("expected container memory limit %s, got %s", want.String(), got.String())
	}

	var foundEnv bool
	for _, e := range c.Env {
		if e.Name == "TS_DEBUG_FIREWALL_MODE" && e.Value == "auto" {
			foundEnv = true
			break
		}
	}

	if !foundEnv {
		t.Errorf("expected TS_DEBUG_FIREWALL_MODE=auto env, container env is %+v", c.Env)
	}

	// The ProxyClass does not set a security context, so the default NET_ADMIN capability must survive.
	if !hasCapability(c, "NET_ADMIN") {
		t.Errorf("expected container to keep the NET_ADMIN capability, got security context %+v", c.SecurityContext)
	}
}

// readyProxyClassStatus returns a ready status; the fake client leaves Generation at 0, so ObservedGeneration is too.
func readyProxyClassStatus() tsapi.ProxyClassStatus {
	return tsapi.ProxyClassStatus{
		Conditions: []metav1.Condition{{
			Type:   string(tsapi.ProxyClassReady),
			Status: metav1.ConditionTrue,
		}},
	}
}
