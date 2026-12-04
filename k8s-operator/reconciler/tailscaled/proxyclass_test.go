// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package tailscaled_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/k8s-operator/reconciler/tailscaled"
)

func TestApplyProxyClass_Env(t *testing.T) {
	t.Parallel()

	ss := &appsv1.StatefulSet{}
	ss.Spec.Template.Spec.Containers = []corev1.Container{{
		Name: "tailscaled",
		Env: []corev1.EnvVar{
			{Name: "TS_KUBE_SECRET", Value: "$(POD_NAME)"},
			{Name: "TS_ENABLE_HEALTH_CHECK", Value: "true"},
		},
	}}

	pc := &tsapi.ProxyClass{
		Spec: tsapi.ProxyClassSpec{
			Metrics: &tsapi.Metrics{Enable: true},
			StatefulSet: &tsapi.StatefulSet{
				Pod: &tsapi.Pod{
					TailscaleContainer: &tsapi.Container{
						Env: []tsapi.Env{
							{Name: "TS_ENABLE_METRICS", Value: "false"},
							{Name: "TS_ENABLE_HEALTH_CHECK", Value: "false"},
							{Name: "TS_DEBUG_FIREWALL_MODE", Value: "auto"},
						},
					},
				},
			},
		},
	}

	// ProxyClass env replaces the operator's entries of the same name, so each name appears once.
	want := []corev1.EnvVar{
		{Name: "TS_KUBE_SECRET", Value: "$(POD_NAME)"},
		{Name: "TS_ENABLE_HEALTH_CHECK", Value: "false"},
		{Name: "TS_ENABLE_METRICS", Value: "false"},
		{Name: "TS_DEBUG_FIREWALL_MODE", Value: "auto"},
	}

	got := tailscaled.ApplyProxyClass(ss, pc, nil, nil).Spec.Template.Spec.Containers[0].Env
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("container env mismatch (-want +got):\n%s", diff)
	}
}

func TestApplyProxyClass_RuntimeClassName(t *testing.T) {
	t.Parallel()

	// Unset: no runtime class is applied.
	ss := &appsv1.StatefulSet{}
	pc := &tsapi.ProxyClass{
		Spec: tsapi.ProxyClassSpec{
			StatefulSet: &tsapi.StatefulSet{Pod: &tsapi.Pod{}},
		},
	}
	if got := tailscaled.ApplyProxyClass(ss, pc, nil, nil).Spec.Template.Spec.RuntimeClassName; got != nil {
		t.Errorf("RuntimeClassName = %v, want nil", *got)
	}

	// Set: the runtime class from ProxyClass is applied to the proxy Pod.
	ss = &appsv1.StatefulSet{}
	pc = &tsapi.ProxyClass{
		Spec: tsapi.ProxyClassSpec{
			StatefulSet: &tsapi.StatefulSet{
				Pod: &tsapi.Pod{RuntimeClassName: new("some-runtime")},
			},
		},
	}
	got := tailscaled.ApplyProxyClass(ss, pc, nil, nil).Spec.Template.Spec.RuntimeClassName
	if got == nil || *got != "some-runtime" {
		t.Errorf("RuntimeClassName = %v, want %q", got, "some-runtime")
	}
}

func TestApplyProxyClass_Probes(t *testing.T) {
	t.Parallel()

	relay := func(env ...corev1.EnvVar) *appsv1.StatefulSet {
		ss := &appsv1.StatefulSet{}
		ss.Spec.Template.Spec.Containers = []corev1.Container{{
			Name: "tailscaled",
			Env:  append([]corev1.EnvVar{{Name: "TS_ENABLE_HEALTH_CHECK", Value: "true"}}, env...),
		}}
		return ss
	}
	withProbes := func(env ...tsapi.Env) *tsapi.ProxyClass {
		return &tsapi.ProxyClass{
			Spec: tsapi.ProxyClassSpec{
				StatefulSet: &tsapi.StatefulSet{
					Pod: &tsapi.Pod{
						TailscaleContainer: &tsapi.Container{
							Env:            env,
							LivenessProbe:  &tsapi.Probe{},
							ReadinessProbe: &tsapi.Probe{FailureThreshold: 6},
						},
					},
				},
			},
		}
	}

	t.Run("set", func(t *testing.T) {
		c := tailscaled.ApplyProxyClass(relay(), withProbes(), nil, nil).Spec.Template.Spec.Containers[0]
		if diff := cmp.Diff(tailscaled.HTTPProbe("/livez", tailscaled.HealthCheckPort, &tsapi.Probe{}, 5), c.LivenessProbe); diff != "" {
			t.Errorf("liveness probe mismatch (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff(tailscaled.HTTPProbe("/readyz", tailscaled.HealthCheckPort, &tsapi.Probe{FailureThreshold: 6}, 1), c.ReadinessProbe); diff != "" {
			t.Errorf("readiness probe mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("unset", func(t *testing.T) {
		pc := &tsapi.ProxyClass{Spec: tsapi.ProxyClassSpec{StatefulSet: &tsapi.StatefulSet{Pod: &tsapi.Pod{TailscaleContainer: &tsapi.Container{}}}}}
		c := tailscaled.ApplyProxyClass(relay(), pc, nil, nil).Spec.Template.Spec.Containers[0]
		if c.LivenessProbe != nil || c.ReadinessProbe != nil {
			t.Errorf("got probes %v, %v; want none", c.LivenessProbe, c.ReadinessProbe)
		}
	})

	t.Run("endpoints-off", func(t *testing.T) {
		pc := withProbes(tsapi.Env{Name: "TS_ENABLE_HEALTH_CHECK", Value: "false"})
		c := tailscaled.ApplyProxyClass(relay(), pc, nil, nil).Spec.Template.Spec.Containers[0]
		if c.LivenessProbe != nil || c.ReadinessProbe != nil {
			t.Errorf("got probes %v, %v; want none when the env turns /livez and /readyz off", c.LivenessProbe, c.ReadinessProbe)
		}
	})
}
