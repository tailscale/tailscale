// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package tailscaled

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
)

// ApplyProbes attaches liveness and readiness probes against the proxy's /livez
// and /readyz endpoints to c, and enables those endpoints via
// TS_ENABLE_HEALTH_CHECK. Each probe is off unless tc sets it. tc may be nil.
// It is a no-op if neither probe is set, or if c's env leaves the endpoints
// unreachable, see [HealthzPort]. If k8sProxy is set, the container runs
// k8s-proxy, which serves the endpoints on HealthCheckPort from its config file
// and ignores the env.
func ApplyProbes(c *corev1.Container, tc *tsapi.Container, k8sProxy bool) {
	if tc == nil || (tc.LivenessProbe == nil && tc.ReadinessProbe == nil) {
		return
	}
	port := HealthCheckPort
	if !k8sProxy {
		var ok bool
		if port, ok = HealthzPort(c.Env); !ok {
			return
		}
		if _, ok := lookupEnv(c.Env, "TS_ENABLE_HEALTH_CHECK"); !ok {
			c.Env = append(c.Env, corev1.EnvVar{Name: "TS_ENABLE_HEALTH_CHECK", Value: "true"})
		}
	}
	if tc.LivenessProbe != nil {
		// Longer than for readiness, as a restart drops the traffic a slow tailscaled still carries.
		c.LivenessProbe = HTTPProbe("/livez", port, tc.LivenessProbe, 5)
	}
	if tc.ReadinessProbe != nil {
		c.ReadinessProbe = HTTPProbe("/readyz", port, tc.ReadinessProbe, 1)
	}
}

// ValidateProbes reports an error if pc sets a liveness or readiness probe but
// its Tailscale container env turns off the /livez and /readyz endpoints, or
// binds them where the kubelet can't reach them. [ApplyProbes] skips the probes
// in that case, so the caller should surface this error instead of running
// the proxy without them. pc may be nil.
func ValidateProbes(pc *tsapi.ProxyClass) error {
	if pc == nil || pc.Spec.StatefulSet == nil || pc.Spec.StatefulSet.Pod == nil || pc.Spec.StatefulSet.Pod.TailscaleContainer == nil {
		return nil
	}
	tc := pc.Spec.StatefulSet.Pod.TailscaleContainer
	if tc.LivenessProbe == nil && tc.ReadinessProbe == nil {
		return nil
	}
	var env []corev1.EnvVar
	for _, e := range tc.Env {
		env = append(env, corev1.EnvVar{Name: string(e.Name), Value: e.Value})
	}
	if _, ok := HealthzPort(env); !ok {
		return fmt.Errorf("the configured ProxyClass %q sets probes, but its TS_HEALTHCHECK_ADDR_PORT, TS_ENABLE_HEALTH_CHECK or TS_LOCAL_ADDR_PORT env var turns off the /livez and /readyz endpoints or binds them where the kubelet can't reach them", pc.Name)
	}
	return nil
}

// HealthzPort returns the port a proxy container serves /livez and /readyz on
// given its env. It returns false if the env turns the endpoints off, or binds
// them where the kubelet can't reach them, as probes would then restart a
// healthy proxy.
func HealthzPort(env []corev1.EnvVar) (int, bool) {
	if _, ok := lookupEnv(env, "TS_HEALTHCHECK_ADDR_PORT"); ok {
		// containerboot refuses to start with both this and TS_ENABLE_HEALTH_CHECK.
		return 0, false
	}
	if v, ok := lookupEnv(env, "TS_ENABLE_HEALTH_CHECK"); ok {
		if on, err := strconv.ParseBool(v); err != nil || !on {
			return 0, false
		}
	}
	v, ok := lookupEnv(env, "TS_LOCAL_ADDR_PORT")
	if !ok {
		return HealthCheckPort, true
	}
	// The host may be an env var reference such as $(POD_IP).
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return 0, false
	}
	if ip, err := netip.ParseAddr(host); host == "localhost" || err == nil && ip.IsLoopback() {
		return 0, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return 0, false
	}
	return int(p), true
}

// HTTPProbe builds an httpGet probe against path on port, using timeout and the
// Kubernetes defaults for unset timing fields.
func HTTPProbe(path string, port int, p *tsapi.Probe, timeout int32) *corev1.Probe {
	return &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			HTTPGet: &corev1.HTTPGetAction{
				Path: path,
				Port: intstr.FromInt(port),
			},
		},
		InitialDelaySeconds: p.InitialDelaySeconds,
		PeriodSeconds:       cmp.Or(p.PeriodSeconds, 10),
		TimeoutSeconds:      cmp.Or(p.TimeoutSeconds, timeout),
		FailureThreshold:    cmp.Or(p.FailureThreshold, 3),
		SuccessThreshold:    1,
	}
}

// lookupEnv returns the value of the last env var in env called name, as
// Kubernetes uses the last of any duplicates.
func lookupEnv(env []corev1.EnvVar, name string) (string, bool) {
	for _, e := range slices.Backward(env) {
		if e.Name == name {
			return e.Value, true
		}
	}
	return "", false
}
