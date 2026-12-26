// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/AlekSi/pointer"
	"github.com/google/go-cmp/cmp"
	"go.uber.org/zap"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	tsoperator "tailscale.com/k8s-operator"
	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/k8s-operator/tsclient"
	"tailscale.com/kube/egressservices"
	"tailscale.com/tstest"
	"tailscale.com/tstime"
)

func TestTailscaleEgressServices(t *testing.T) {
	pg := &tsapi.ProxyGroup{
		TypeMeta: metav1.TypeMeta{Kind: "ProxyGroup", APIVersion: "tailscale.com/v1alpha1"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "foo",
			UID:  types.UID("1234-UID"),
		},
		Spec: tsapi.ProxyGroupSpec{
			Replicas: pointer.To[int32](3),
			Type:     tsapi.ProxyGroupTypeEgress,
		},
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pgEgressCMName("foo"),
			Namespace: "operator-ns",
		},
	}
	fc := fake.NewClientBuilder().
		WithScheme(tsapi.GlobalScheme).
		WithObjects(pg, cm).
		WithStatusSubresource(pg).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: clusterIPInterceptor("10.96.0.1"),
		}).
		Build()
	zl, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}
	clock := tstest.NewClock(tstest.ClockOpts{})

	esr := &egressSvcsReconciler{
		Client:      fc,
		logger:      zl.Sugar(),
		clock:       clock,
		tsNamespace: "operator-ns",
	}
	tailnetTargetFQDN := "foo.bar.ts.net."
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test",
			Namespace: "default",
			UID:       types.UID("1234-UID"),
			Annotations: map[string]string{
				AnnotationTailnetTargetFQDN: tailnetTargetFQDN,
				AnnotationProxyGroup:        "foo",
			},
		},
		Spec: corev1.ServiceSpec{
			ExternalName: "placeholder",
			Type:         corev1.ServiceTypeExternalName,
			Selector:     nil,
			Ports: []corev1.ServicePort{
				{
					Protocol: "TCP",
					Port:     80,
				},
			},
		},
	}

	t.Run("service_one_unnamed_port", func(t *testing.T) {
		mustCreate(t, fc, svc)
		expectReconciled(t, esr, "default", "test")
		validateReadyService(t, fc, esr, svc, clock, zl, cm)
	})
	t.Run("service_add_two_named_ports", func(t *testing.T) {
		svc.Spec.Ports = []corev1.ServicePort{{Protocol: "TCP", Port: 80, Name: "http"}, {Protocol: "TCP", Port: 443, Name: "https"}}
		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			s.Spec.Ports = svc.Spec.Ports
		})
		expectReconciled(t, esr, "default", "test")
		validateReadyService(t, fc, esr, svc, clock, zl, cm)
	})
	t.Run("service_add_udp_port", func(t *testing.T) {
		svc.Spec.Ports = append(svc.Spec.Ports, corev1.ServicePort{Port: 53, Protocol: "UDP", Name: "dns"})
		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			s.Spec.Ports = svc.Spec.Ports
		})
		expectReconciled(t, esr, "default", "test")
		validateReadyService(t, fc, esr, svc, clock, zl, cm)
	})
	t.Run("service_change_protocol", func(t *testing.T) {
		svc.Spec.Ports = []corev1.ServicePort{{Protocol: "TCP", Port: 80, Name: "http"}, {Protocol: "TCP", Port: 443, Name: "https"}, {Port: 53, Protocol: "TCP", Name: "tcp_dns"}}
		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			s.Spec.Ports = svc.Spec.Ports
		})
		expectReconciled(t, esr, "default", "test")
		validateReadyService(t, fc, esr, svc, clock, zl, cm)
	})

	t.Run("endpointslice_deletion_recovery", func(t *testing.T) {
		name := findGenNameForEgressSvcResources(t, fc, svc)
		epsName := fmt.Sprintf("%s-ipv4", name)
		// Delete the EndpointSlice and verify it is recreated.
		eps := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name:      epsName,
				Namespace: "operator-ns",
			},
		}
		if err := fc.Delete(t.Context(), eps); err != nil {
			t.Fatalf("error deleting EndpointSlice: %v", err)
		}
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", epsName)
		validateReadyService(t, fc, esr, svc, clock, zl, cm)
	})

	t.Run("user_port_9002_gets_allocated_target_port", func(t *testing.T) {
		svc.Spec.Ports = []corev1.ServicePort{
			{Protocol: "TCP", Port: 80, Name: "http"},
			{Protocol: "TCP", Port: 9002, Name: "custom-port"},
		}
		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			s.Spec.Ports = svc.Spec.Ports
		})
		expectReconciled(t, esr, "default", "test")

		name := findGenNameForEgressSvcResources(t, fc, svc)
		clusterSvc := mustGetClusterIPSvc(t, fc, name)

		idx := slices.IndexFunc(clusterSvc.Spec.Ports, func(p corev1.ServicePort) bool {
			return p.Port == 9002 && p.Name == "custom-port"
		})
		if idx == -1 {
			t.Fatal("user port 9002 not found")
		}
		if tp := clusterSvc.Spec.Ports[idx].TargetPort.IntVal; tp < minMatchPort || tp >= minMatchPort+maxPorts {
			t.Errorf("user port 9002 TargetPort = %d, want [%d, %d)", tp, minMatchPort, minMatchPort+maxPorts)
		}

		idx = slices.IndexFunc(clusterSvc.Spec.Ports, func(p corev1.ServicePort) bool {
			return p.Name == "tailscale-health-check"
		})
		if idx == -1 {
			t.Fatal("health check port not found")
		}
		if got := clusterSvc.Spec.Ports[idx].Port; got != 9003 {
			t.Errorf("health check Port = %d, want 9003", got)
		}
		if got := clusterSvc.Spec.Ports[idx].TargetPort.IntVal; got != 9002 {
			t.Errorf("health check TargetPort = %d, want 9002", got)
		}
	})

	t.Run("delete_external_name_service", func(t *testing.T) {
		name := findGenNameForEgressSvcResources(t, fc, svc)
		if err := fc.Delete(context.Background(), svc); err != nil {
			t.Fatalf("error deleting ExternalName Service: %v", err)
		}
		expectReconciled(t, esr, "default", "test")
		// Verify that ClusterIP Service and EndpointSlice have been deleted.
		expectMissing[corev1.Service](t, fc, "operator-ns", name)
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", fmt.Sprintf("%s-ipv4", name))
		// Verify that service config has been deleted from the ConfigMap.
		mustNotHaveConfigForSvc(t, fc, svc, cm)
	})
}

func validateReadyService(t *testing.T, fc client.WithWatch, esr *egressSvcsReconciler, svc *corev1.Service, clock *tstest.Clock, zl *zap.Logger, cm *corev1.ConfigMap) {
	expectReconciled(t, esr, "default", "test")
	// Verify that a ClusterIP Service has been created.
	name := findGenNameForEgressSvcResources(t, fc, svc)
	expectEqual(t, fc, clusterIPSvc(name, svc), removeTargetPortsFromSvc, removeClusterIPsFromSvc)
	clusterSvc := mustGetClusterIPSvc(t, fc, name)
	// Verify that an EndpointSlice has been created.
	expectEqual(t, fc, endpointSlice(name, svc, clusterSvc, discoveryv1.AddressTypeIPv4))
	// Verify that ConfigMap contains configuration for the new egress service.
	mustHaveConfigForSvc(t, fc, svc, clusterSvc, cm, zl)
	r := svcConfiguredReason(svc, true, zl.Sugar())
	// Verify that the user-created ExternalName Service has Configured set to true and ExternalName pointing to the
	// CluterIP Service.
	svc.Status.Conditions = []metav1.Condition{
		condition(tsapi.EgressSvcValid, metav1.ConditionTrue, "EgressSvcValid", "EgressSvcValid", clock),
		condition(tsapi.EgressSvcConfigured, metav1.ConditionTrue, r, r, clock),
	}
	svc.ObjectMeta.Finalizers = []string{egressFinalizerForProxyGroup(svc.Annotations[AnnotationProxyGroup])}
	svc.Spec.ExternalName = fmt.Sprintf("%s.operator-ns.svc.cluster.local", name)
	expectEqual(t, fc, svc)

}

func condition(typ tsapi.ConditionType, st metav1.ConditionStatus, r, msg string, clock tstime.Clock) metav1.Condition {
	return metav1.Condition{
		Type:               string(typ),
		Status:             st,
		LastTransitionTime: conditionTime(clock),
		Reason:             r,
		Message:            msg,
	}
}

func findGenNameForEgressSvcResources(t *testing.T, client client.Client, svc *corev1.Service) string {
	t.Helper()
	labels := egressSvcChildResourceLabels(svc)
	s, err := getSingleObject[corev1.Service](context.Background(), client, "operator-ns", labels)
	if err != nil {
		t.Fatalf("finding ClusterIP Service for ExternalName Service %s: %v", svc.Name, err)
	}
	if s == nil {
		t.Fatalf("no ClusterIP Service found for ExternalName Service %q", svc.Name)
	}
	return s.GetName()
}

func clusterIPSvc(name string, extNSvc *corev1.Service) *corev1.Service {
	labels := egressSvcChildResourceLabels(extNSvc)
	ports := make([]corev1.ServicePort, len(extNSvc.Spec.Ports))
	for i, port := range extNSvc.Spec.Ports {
		ports[i] = corev1.ServicePort{ // Copy the port to avoid modifying the original.
			Name:     port.Name,
			Port:     port.Port,
			Protocol: port.Protocol,
		}
		if port.Name == "" {
			ports[i].Name = "tailscale-unnamed"
		}
	}
	ports = append(ports, corev1.ServicePort{
		Name:       "tailscale-health-check",
		Port:       9002,
		TargetPort: intstr.FromInt(9002),
		Protocol:   "TCP",
	})
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:         name,
			Namespace:    "operator-ns",
			GenerateName: fmt.Sprintf("ts-%s-", extNSvc.Name),
			Labels:       labels,
		},
		Spec: corev1.ServiceSpec{
			Type:           corev1.ServiceTypeClusterIP,
			IPFamilyPolicy: new(corev1.IPFamilyPolicyPreferDualStack),
			Ports:          ports,
		},
	}
}

func mustGetClusterIPSvc(t *testing.T, cl client.Client, name string) *corev1.Service {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "operator-ns",
		},
	}
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(svc), svc); err != nil {
		t.Fatalf("error retrieving Service")
	}
	return svc
}

func endpointSlice(name string, extNSvc, clusterIPSvc *corev1.Service, addrType discoveryv1.AddressType) *discoveryv1.EndpointSlice {
	labels := egressSvcChildResourceLabels(extNSvc)
	labels[discoveryv1.LabelManagedBy] = "tailscale.com"
	labels[discoveryv1.LabelServiceName] = name
	suffix := "ipv4"
	if addrType == discoveryv1.AddressTypeIPv6 {
		suffix = "ipv6"
	}
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-%s", name, suffix),
			Namespace: "operator-ns",
			Labels:    labels,
		},
		Ports:       portsForEndpointSlice(clusterIPSvc),
		AddressType: addrType,
	}
}

func portsForEndpointSlice(svc *corev1.Service) []discoveryv1.EndpointPort {
	ports := make([]discoveryv1.EndpointPort, 0)
	for _, p := range svc.Spec.Ports {
		ports = append(ports, discoveryv1.EndpointPort{
			Name:     &p.Name,
			Protocol: &p.Protocol,
			Port:     new(p.TargetPort.IntVal),
		})
	}
	return ports
}

func mustHaveConfigForSvc(t *testing.T, cl client.Client, extNSvc, clusterIPSvc *corev1.Service, cm *corev1.ConfigMap, lg *zap.Logger) {
	t.Helper()
	wantsCfg := egressSvcCfg(extNSvc, clusterIPSvc, clusterIPSvc.Namespace, lg.Sugar())
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(cm), cm); err != nil {
		t.Fatalf("Error retrieving ConfigMap: %v", err)
	}
	name := tailnetSvcName(extNSvc)
	gotCfg := configFromCM(t, cm, name)
	if gotCfg == nil {
		t.Fatalf("No config found for service %q", name)
	}
	if diff := cmp.Diff(*gotCfg, wantsCfg); diff != "" {
		t.Fatalf("unexpected config for service %q (-got +want):\n%s", name, diff)
	}
}

func mustNotHaveConfigForSvc(t *testing.T, cl client.Client, extNSvc *corev1.Service, cm *corev1.ConfigMap) {
	t.Helper()
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(cm), cm); err != nil {
		t.Fatalf("Error retrieving ConfigMap: %v", err)
	}
	name := tailnetSvcName(extNSvc)
	gotCfg := configFromCM(t, cm, name)
	if gotCfg != nil {
		t.Fatalf("Config  %#+v for service %q found when it should not be present", gotCfg, name)
	}
}

func configFromCM(t *testing.T, cm *corev1.ConfigMap, svcName string) *egressservices.Config {
	t.Helper()
	cfgBs, ok := cm.BinaryData[egressservices.KeyEgressServices]
	if !ok {
		return nil
	}
	cfgs := egressservices.Configs{}
	if err := json.Unmarshal(cfgBs, &cfgs); err != nil {
		t.Fatalf("error unmarshalling config: %v", err)
	}
	cfg, ok := cfgs[svcName]
	if ok {
		return &cfg
	}
	return nil
}

func TestTailscaleEgressServicesDualStack(t *testing.T) {
	pg := &tsapi.ProxyGroup{
		TypeMeta: metav1.TypeMeta{Kind: "ProxyGroup", APIVersion: "tailscale.com/v1alpha1"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "foo",
			UID:  types.UID("1234-UID"),
		},
		Spec: tsapi.ProxyGroupSpec{
			Replicas: pointer.To[int32](3),
			Type:     tsapi.ProxyGroupTypeEgress,
		},
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pgEgressCMName("foo"),
			Namespace: "operator-ns",
		},
	}
	fc := fake.NewClientBuilder().
		WithScheme(tsapi.GlobalScheme).
		WithObjects(pg, cm).
		WithStatusSubresource(pg).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: clusterIPInterceptor("10.96.0.1", "fd00::1"),
		}).
		Build()
	zl, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}
	clock := tstest.NewClock(tstest.ClockOpts{})

	esr := &egressSvcsReconciler{
		Client:      fc,
		logger:      zl.Sugar(),
		clock:       clock,
		tsNamespace: "operator-ns",
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test",
			Namespace: "default",
			UID:       types.UID("1234-UID"),
			Annotations: map[string]string{
				AnnotationTailnetTargetFQDN: "foo.bar.ts.net.",
				AnnotationProxyGroup:        "foo",
			},
		},
		Spec: corev1.ServiceSpec{
			ExternalName: "placeholder",
			Type:         corev1.ServiceTypeExternalName,
			Selector:     nil,
			Ports: []corev1.ServicePort{
				{
					Protocol: "TCP",
					Port:     80,
				},
			},
		},
	}

	t.Run("dual_stack_creates_both_endpoint_slices", func(t *testing.T) {
		mustCreate(t, fc, svc)
		expectReconciled(t, esr, "default", "test")
		validateReadyService(t, fc, esr, svc, clock, zl, cm)
		// Also verify the IPv6 EndpointSlice was created.
		name := findGenNameForEgressSvcResources(t, fc, svc)
		clusterSvc := mustGetClusterIPSvc(t, fc, name)
		expectEqual(t, fc, endpointSlice(name, svc, clusterSvc, discoveryv1.AddressTypeIPv6))
	})

	t.Run("dual_stack_endpointslice_deletion_recovery", func(t *testing.T) {
		name := findGenNameForEgressSvcResources(t, fc, svc)
		// Delete both IPv4 and IPv6 EndpointSlices.
		for _, suffix := range []string{"ipv4", "ipv6"} {
			epsName := fmt.Sprintf("%s-%s", name, suffix)
			eps := &discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:      epsName,
					Namespace: "operator-ns",
				},
			}
			if err := fc.Delete(t.Context(), eps); err != nil {
				t.Fatalf("error deleting EndpointSlice %s: %v", epsName, err)
			}
			expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", epsName)
		}
		// Reconcile should recreate both.
		validateReadyService(t, fc, esr, svc, clock, zl, cm)
		clusterSvc := mustGetClusterIPSvc(t, fc, name)
		expectEqual(t, fc, endpointSlice(name, svc, clusterSvc, discoveryv1.AddressTypeIPv6))
	})

	t.Run("dual_stack_single_endpointslice_deletion_recovery", func(t *testing.T) {
		name := findGenNameForEgressSvcResources(t, fc, svc)
		// Delete only the IPv6 EndpointSlice.
		epsName := fmt.Sprintf("%s-ipv6", name)
		eps := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name:      epsName,
				Namespace: "operator-ns",
			},
		}
		if err := fc.Delete(t.Context(), eps); err != nil {
			t.Fatalf("error deleting EndpointSlice %s: %v", epsName, err)
		}
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", epsName)
		// Reconcile should recreate the missing IPv6 EndpointSlice while leaving
		// the IPv4 one untouched.
		validateReadyService(t, fc, esr, svc, clock, zl, cm)
		clusterSvc := mustGetClusterIPSvc(t, fc, name)
		expectEqual(t, fc, endpointSlice(name, svc, clusterSvc, discoveryv1.AddressTypeIPv6))
		expectEqual(t, fc, endpointSlice(name, svc, clusterSvc, discoveryv1.AddressTypeIPv4))
	})

	t.Run("delete_dual_stack_service", func(t *testing.T) {
		name := findGenNameForEgressSvcResources(t, fc, svc)
		if err := fc.Delete(context.Background(), svc); err != nil {
			t.Fatalf("error deleting ExternalName Service: %v", err)
		}
		expectReconciled(t, esr, "default", "test")
		expectMissing[corev1.Service](t, fc, "operator-ns", name)
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", fmt.Sprintf("%s-ipv4", name))
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", fmt.Sprintf("%s-ipv6", name))
		mustNotHaveConfigForSvc(t, fc, svc, cm)
	})
}

// TestEgressServiceGatedProvision verifies that egress provisioning is gated on
// up-to-date configuration. If an expected EndpointSlice is
// missing, provision must recreate it, without depending on a configuration change
// and without reshuffling the ClusterIP Service ports.
func TestEgressServiceGatedProvision(t *testing.T) {
	pg := &tsapi.ProxyGroup{
		TypeMeta: metav1.TypeMeta{Kind: "ProxyGroup", APIVersion: "tailscale.com/v1alpha1"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "foo",
			UID:  types.UID("1234-UID"),
		},
		Spec: tsapi.ProxyGroupSpec{
			Replicas: pointer.To[int32](3),
			Type:     tsapi.ProxyGroupTypeEgress,
		},
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pgEgressCMName("foo"),
			Namespace: "operator-ns",
		},
	}
	zl, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}
	clock := tstest.NewClock(tstest.ClockOpts{})
	// Mark the ProxyGroup Available so validateClusterResources does not strip
	// the EgressSvcConfigured condition.
	tsoperator.SetProxyGroupCondition(pg, tsapi.ProxyGroupAvailable, metav1.ConditionTrue, "foo", "foo", pg.Generation, clock, zl.Sugar())

	fc := fake.NewClientBuilder().
		WithScheme(tsapi.GlobalScheme).
		WithObjects(pg, cm).
		WithStatusSubresource(pg, &corev1.Service{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: clusterIPInterceptor("10.96.0.1"),
		}).
		Build()

	esr := &egressSvcsReconciler{
		Client:      fc,
		logger:      zl.Sugar(),
		clock:       clock,
		tsNamespace: "operator-ns",
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test",
			Namespace: "default",
			UID:       types.UID("1234-UID"),
			Annotations: map[string]string{
				AnnotationTailnetTargetFQDN: "foo.bar.ts.net.",
				AnnotationProxyGroup:        "foo",
			},
		},
		Spec: corev1.ServiceSpec{
			ExternalName: "placeholder",
			Type:         corev1.ServiceTypeExternalName,
			Ports: []corev1.ServicePort{
				{Protocol: "TCP", Port: 80},
			},
		},
	}
	mustCreate(t, fc, svc)

	// First reconcile: provisions the single-stack (IPv4) EndpointSlice and sets
	// EgressSvcConfigured=True.
	expectReconciled(t, esr, "default", "test")
	name := findGenNameForEgressSvcResources(t, fc, svc)
	v4Name := fmt.Sprintf("%s-ipv4", name)
	v6Name := fmt.Sprintf("%s-ipv6", name)
	expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", v6Name)
	gotSvc := &corev1.Service{}
	if err := fc.Get(t.Context(), client.ObjectKey{Namespace: "default", Name: "test"}, gotSvc); err != nil {
		t.Fatalf("getting Service: %v", err)
	}
	if cond := tsoperator.GetServiceCondition(gotSvc, tsapi.EgressSvcConfigured); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("EgressSvcConfigured condition not True after first reconcile: %+v", cond)
	}

	// Second reconcile: the service is up to date (same single family), so the
	// gate must skip provision and not rewrite the IPv4 EndpointSlice.
	v4Before := mustGetEndpointSlice(t, fc, v4Name)
	expectReconciled(t, esr, "default", "test")
	v4After := mustGetEndpointSlice(t, fc, v4Name)
	if v4Before.ResourceVersion != v4After.ResourceVersion {
		t.Errorf("IPv4 EndpointSlice was rewritten on a no-op reconcile: resourceVersion %s -> %s", v4Before.ResourceVersion, v4After.ResourceVersion)
	}

	// If an expected EndpointSlice is missing while the config is up to date, the
	// missingEndpointSliceFamilies check must flip the gate false so provision reruns
	// and recreates the slice, without reshuffling the ClusterIP Service ports.
	clusterPortsBefore := mustGetClusterIPSvc(t, fc, name).Spec.Ports
	if err := fc.Delete(t.Context(), &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Name: v4Name, Namespace: "operator-ns"},
	}); err != nil {
		t.Fatalf("deleting EndpointSlice: %v", err)
	}
	expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", v4Name)
	expectReconciled(t, esr, "default", "test")
	clusterSvc := mustGetClusterIPSvc(t, fc, name)
	expectEqual(t, fc, endpointSlice(name, svc, clusterSvc, discoveryv1.AddressTypeIPv4))
	if diff := cmp.Diff(clusterSvc.Spec.Ports, clusterPortsBefore); diff != "" {
		t.Errorf("ClusterIP Service ports changed after reprovision (-got +want):\n%s", diff)
	}
}

func mustGetEndpointSlice(t *testing.T, cl client.Client, name string) *discoveryv1.EndpointSlice {
	t.Helper()
	eps := &discoveryv1.EndpointSlice{}
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: "operator-ns", Name: name}, eps); err != nil {
		t.Fatalf("getting EndpointSlice %s: %v", name, err)
	}
	return eps
}

// clusterIPInterceptor returns an interceptor.Funcs Create function that
// simulates the API server assigning ClusterIPs to ClusterIP Services.
// This is required because the reconciler iterates ClusterIPs to create
// per-family EndpointSlices but the fake client does not assign ClusterIPs.
func clusterIPInterceptor(clusterIPs ...string) func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
	return func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if svc, ok := obj.(*corev1.Service); ok && svc.Spec.Type == corev1.ServiceTypeClusterIP {
			svc.Spec.ClusterIPs = clusterIPs
			svc.Spec.ClusterIP = clusterIPs[0]
		}
		return c.Create(ctx, obj, opts...)
	}
}

// TestMissingEndpointSliceFamilies verifies that the check reports an expected IP family's
// EndpointSlice as missing until a slice named for the current ClusterIP Service exists.
func TestMissingEndpointSliceFamilies(t *testing.T) {
	zl, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}
	extNSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test",
			Namespace: "default",
			Annotations: map[string]string{
				AnnotationTailnetTargetFQDN: "foo.bar.ts.net.",
				AnnotationProxyGroup:        "foo",
			},
		},
	}
	current := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "ts-foo-current", Namespace: "operator-ns"}}
	fc := fake.NewClientBuilder().
		WithScheme(tsapi.GlobalScheme).
		Build()
	esr := &egressSvcsReconciler{Client: fc, logger: zl.Sugar(), tsNamespace: "operator-ns"}

	// No slice exists for the current ClusterIP Service yet.
	missing, err := esr.missingEndpointSliceFamilies(t.Context(), current, []discoveryv1.AddressType{discoveryv1.AddressTypeIPv4})
	if err != nil {
		t.Fatalf("missingEndpointSliceFamilies: %v", err)
	}
	if !missing {
		t.Error("expected missing=true when no EndpointSlice exists for the current ClusterIP Service")
	}

	// Should not be mising once the EndpointSlice exists.
	mustCreate(t, fc, endpointSlice("ts-foo-current", extNSvc, current, discoveryv1.AddressTypeIPv4))
	missing, err = esr.missingEndpointSliceFamilies(t.Context(), current, []discoveryv1.AddressType{discoveryv1.AddressTypeIPv4})
	if err != nil {
		t.Fatalf("missingEndpointSliceFamilies: %v", err)
	}
	if missing {
		t.Error("expected missing=false once the current ClusterIP Service's IPv4 slice exists")
	}
}

func TestEgressProxyGroupMoveCleansUpPreviousGroup(t *testing.T) {
	t.Run("move", func(t *testing.T) { testEgressProxyGroupMove(t, false, false) })
	t.Run("retry_cleanup", func(t *testing.T) { testEgressProxyGroupMove(t, true, false) })
	t.Run("delete_before_move", func(t *testing.T) { testEgressProxyGroupMove(t, false, true) })
	t.Run("delete_while_cleanup_pending", func(t *testing.T) { testEgressProxyGroupMove(t, true, true) })
}

func testEgressProxyGroupMove(t *testing.T, retryCleanup, deleteService bool) {
	const operatorNamespace = "operator-ns"
	newGroup := func(name string) (*tsapi.ProxyGroup, *corev1.ConfigMap) {
		return &tsapi.ProxyGroup{
			ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(name)},
			Spec:       tsapi.ProxyGroupSpec{Type: tsapi.ProxyGroupTypeEgress},
		}, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: pgEgressCMName(name)},
		}
	}
	previous, previousConfig := newGroup("foo")
	destination, destinationConfig := newGroup("bar")
	logger := zap.NewNop()
	clock := tstest.NewClock(tstest.ClockOpts{})
	tsoperator.SetProxyGroupCondition(previous, tsapi.ProxyGroupAvailable, metav1.ConditionTrue, "Available", "Available", previous.Generation, clock, logger.Sugar())
	// The retry case exercises validation clearing EgressSvcConfigured when
	// the destination has no Available condition.
	if !retryCleanup {
		tsoperator.SetProxyGroupCondition(destination, tsapi.ProxyGroupAvailable, metav1.ConditionTrue, "Available", "Available", destination.Generation, clock, logger.Sugar())
	}
	cleanupErr := errors.New("temporary EndpointSlice cleanup failure")
	failCleanup := retryCleanup
	kube := fake.NewClientBuilder().
		WithScheme(tsapi.GlobalScheme).
		WithObjects(previous, previousConfig, destination, destinationConfig).
		WithStatusSubresource(previous, destination).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: clusterIPInterceptor("10.96.0.1"),
			DeleteAllOf: func(ctx context.Context, kube client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
				if _, ok := obj.(*discoveryv1.EndpointSlice); ok && failCleanup {
					failCleanup = false
					return cleanupErr
				}
				return kube.DeleteAllOf(ctx, obj, opts...)
			},
		}).
		Build()
	reconciler := &egressSvcsReconciler{
		Client:      kube,
		logger:      logger.Sugar(),
		clock:       clock,
		tsNamespace: operatorNamespace,
	}
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "egress",
			Namespace: "default",
			UID:       "egress-uid",
			Annotations: map[string]string{
				AnnotationProxyGroup:        previous.Name,
				AnnotationTailnetTargetFQDN: "foo.bar.ts.net.",
			},
		},
		Spec: corev1.ServiceSpec{
			Type:         corev1.ServiceTypeExternalName,
			ExternalName: "placeholder",
			Ports:        []corev1.ServicePort{{Protocol: corev1.ProtocolTCP, Port: 80}},
		},
	}
	otherService := service.DeepCopy()
	otherService.Name = "other-egress"
	otherService.UID = "other-egress-uid"
	mustCreate(t, kube, otherService)
	expectReconciled(t, reconciler, otherService.Namespace, otherService.Name)
	otherServiceName := findGenNameForEgressSvcResources(t, kube, otherService)

	mustCreate(t, kube, service)
	expectReconciled(t, reconciler, service.Namespace, service.Name)
	previousServiceName := findGenNameForEgressSvcResources(t, kube, service)
	previousService := mustGetClusterIPSvc(t, kube, previousServiceName)
	mustHaveConfigForSvc(t, kube, service, previousService, previousConfig, logger)

	mustUpdate(t, kube, service.Namespace, service.Name, func(s *corev1.Service) {
		s.Annotations[AnnotationProxyGroup] = destination.Name
	})
	if retryCleanup {
		_, err := reconciler.Reconcile(t.Context(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(service)})
		if !errors.Is(err, cleanupErr) {
			t.Fatalf("reconcile error = %v, want %v", err, cleanupErr)
		}
		mustGetClusterIPSvc(t, kube, previousServiceName)
		mustGetEndpointSlice(t, kube, previousServiceName+"-ipv4")
	}
	var destinationServiceName string
	if retryCleanup && deleteService {
		if err := kube.Get(t.Context(), client.ObjectKeyFromObject(service), service); err != nil {
			t.Fatal(err)
		}
		destinationServiceName = findGenNameForEgressSvcResources(t, kube, service)
		destinationService := mustGetClusterIPSvc(t, kube, destinationServiceName)
		mustHaveConfigForSvc(t, kube, service, destinationService, destinationConfig, logger)
		mustGetEndpointSlice(t, kube, destinationServiceName+"-ipv4")
	}
	if deleteService {
		if err := kube.Delete(t.Context(), service); err != nil {
			t.Fatal(err)
		}
	}
	expectReconciled(t, reconciler, service.Namespace, service.Name)
	if deleteService {
		expectMissing[corev1.Service](t, kube, service.Namespace, service.Name)
		mustNotHaveConfigForSvc(t, kube, service, destinationConfig)
		if destinationServiceName != "" {
			expectMissing[corev1.Service](t, kube, operatorNamespace, destinationServiceName)
			expectMissing[discoveryv1.EndpointSlice](t, kube, operatorNamespace, destinationServiceName+"-ipv4")
		}
	} else {
		if err := kube.Get(t.Context(), client.ObjectKeyFromObject(service), service); err != nil {
			t.Fatal(err)
		}
		destinationServiceName := findGenNameForEgressSvcResources(t, kube, service)
		destinationService := mustGetClusterIPSvc(t, kube, destinationServiceName)
		wantExternalName := destinationServiceName + "." + operatorNamespace + ".svc.cluster.local"
		if service.Spec.ExternalName != wantExternalName {
			t.Errorf("ExternalName = %q, want %q", service.Spec.ExternalName, wantExternalName)
		}
		wantReason := svcConfiguredReason(service, true, logger.Sugar())
		if cond := tsoperator.GetServiceCondition(service, tsapi.EgressSvcConfigured); cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != wantReason {
			t.Errorf("EgressSvcConfigured = %+v, want True with reason %q", cond, wantReason)
		}
		mustHaveConfigForSvc(t, kube, service, destinationService, destinationConfig, logger)
		expectEqual(t, kube, endpointSlice(destinationServiceName, service, destinationService, discoveryv1.AddressTypeIPv4))
	}

	t.Run("previous_config", func(t *testing.T) {
		mustNotHaveConfigForSvc(t, kube, service, previousConfig)
	})
	t.Run("previous_service", func(t *testing.T) {
		expectMissing[corev1.Service](t, kube, operatorNamespace, previousServiceName)
	})
	t.Run("previous_endpoint_slice", func(t *testing.T) {
		expectMissing[discoveryv1.EndpointSlice](t, kube, operatorNamespace, previousServiceName+"-ipv4")
	})
	otherClusterIP := mustGetClusterIPSvc(t, kube, otherServiceName)
	mustHaveConfigForSvc(t, kube, otherService, otherClusterIP, previousConfig, logger)
	mustGetEndpointSlice(t, kube, otherServiceName+"-ipv4")
}

// TestEgressServicePortAllocation verifies that the reconciler allocates match
// ports until the ProxyGroup uses maxPorts of them, and that the health check
// port does not count towards the limit.
func TestEgressServicePortAllocation(t *testing.T) {
	tests := []struct {
		name      string
		usedPorts int
		wantErr   bool
	}{
		{name: "above_old_limit", usedPorts: 1000},
		{name: "one_below_limit", usedPorts: maxPorts - 1},
		{name: "at_limit", usedPorts: maxPorts, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pg := &tsapi.ProxyGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "foo"},
				Spec:       tsapi.ProxyGroupSpec{Type: tsapi.ProxyGroupTypeEgress},
			}
			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      pgEgressCMName("foo"),
					Namespace: "operator-ns",
				},
			}
			// A ClusterIP Service for another egress service on the same
			// ProxyGroup that already uses tt.usedPorts match ports.
			existing := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "existing",
					Namespace: "operator-ns",
					Labels:    map[string]string{labelProxyGroup: "foo"},
				},
				Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP},
			}
			for i := range tt.usedPorts {
				existing.Spec.Ports = append(existing.Spec.Ports, corev1.ServicePort{
					Name:       fmt.Sprintf("port-%d", i),
					Protocol:   "TCP",
					Port:       int32(i + 1),
					TargetPort: intstr.FromInt32(minMatchPort + int32(i)),
				})
			}
			existing.Spec.Ports = append(existing.Spec.Ports, corev1.ServicePort{
				Name:       tsHealthCheckPortName,
				Protocol:   "TCP",
				Port:       defaultLocalAddrPort,
				TargetPort: intstr.FromInt(defaultLocalAddrPort),
			})
			fc := fake.NewClientBuilder().
				WithScheme(tsapi.GlobalScheme).
				WithObjects(pg, cm, existing).
				WithStatusSubresource(pg).
				WithInterceptorFuncs(interceptor.Funcs{
					Create: clusterIPInterceptor("10.96.0.1"),
				}).
				Build()
			zl, err := zap.NewDevelopment()
			if err != nil {
				t.Fatal(err)
			}
			esr := &egressSvcsReconciler{
				Client:      fc,
				logger:      zl.Sugar(),
				clock:       tstest.NewClock(tstest.ClockOpts{}),
				tsNamespace: "operator-ns",
			}
			svc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test",
					Namespace: "default",
					UID:       types.UID("1234-UID"),
					Annotations: map[string]string{
						AnnotationTailnetTargetFQDN: "foo.bar.ts.net.",
						AnnotationProxyGroup:        "foo",
					},
				},
				Spec: corev1.ServiceSpec{
					ExternalName: "placeholder",
					Type:         corev1.ServiceTypeExternalName,
					Ports:        []corev1.ServicePort{{Protocol: "TCP", Port: 80}},
				},
			}
			mustCreate(t, fc, svc)

			_, err = esr.Reconcile(t.Context(), reconcile.Request{
				NamespacedName: types.NamespacedName{Namespace: "default", Name: "test"},
			})
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "unable to allocate additional ports") {
					t.Fatalf("Reconcile: got error %v, want a port allocation error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Reconcile: unexpected error: %v", err)
			}
			name := findGenNameForEgressSvcResources(t, fc, svc)
			clusterSvc := mustGetClusterIPSvc(t, fc, name)
			for _, p := range clusterSvc.Spec.Ports {
				if p.Name == tsHealthCheckPortName {
					continue
				}
				if got := p.TargetPort.IntVal; got < minMatchPort+int32(tt.usedPorts) || got >= minMatchPort+maxPorts {
					t.Errorf("got match port %d, want a free port in range [%d, %d)", got, minMatchPort+tt.usedPorts, minMatchPort+maxPorts)
				}
			}
		})
	}
}

// TestEgressServiceCleanupOnProxyGroupAnnotationRemoved is a regression test
// for tailscale/tailscale#22356. Removing the tailscale.com/proxy-group
// annotation from an egress Service must still trigger egressSvcsReconciler to
// remove the Service's entry from the ProxyGroup egress ConfigMap, delete its
// ClusterIP Service and EndpointSlice, and release its finalizer, without
// ServiceReconciler stripping the finalizer or colliding with the ClusterIP
// Service before cleanup finishes.
func TestEgressServiceCleanupOnProxyGroupAnnotationRemoved(t *testing.T) {
	setup := func(t *testing.T, extraInterceptor interceptor.Funcs) (client.WithWatch, *egressSvcsReconciler, *ServiceReconciler, *egressSvcsReadinessReconciler, *corev1.ConfigMap, *corev1.Service, *corev1.Service, string) {
		t.Helper()
		pg := &tsapi.ProxyGroup{
			TypeMeta: metav1.TypeMeta{Kind: "ProxyGroup", APIVersion: "tailscale.com/v1alpha1"},
			ObjectMeta: metav1.ObjectMeta{
				Name: "foo",
				UID:  types.UID("pg-uid"),
			},
			Spec: tsapi.ProxyGroupSpec{
				Replicas: pointer.To[int32](2),
				Type:     tsapi.ProxyGroupTypeEgress,
			},
		}
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      pgEgressCMName("foo"),
				Namespace: "operator-ns",
			},
		}
		zl := zap.Must(zap.NewDevelopment())
		clock := tstest.NewClock(tstest.ClockOpts{})
		tsoperator.SetProxyGroupCondition(pg, tsapi.ProxyGroupAvailable, metav1.ConditionTrue, "Ready", "Ready", pg.Generation, clock, zl.Sugar())

		createIP := clusterIPInterceptor("10.96.0.1")
		if extraInterceptor.Create == nil {
			extraInterceptor.Create = createIP
		}
		fc := fake.NewClientBuilder().
			WithScheme(tsapi.GlobalScheme).
			WithObjects(pg, cm).
			WithStatusSubresource(pg, &corev1.Service{}).
			WithInterceptorFuncs(extraInterceptor).
			Build()

		esr := &egressSvcsReconciler{
			Client:      fc,
			logger:      zl.Sugar(),
			recorder:    record.NewFakeRecorder(10),
			clock:       clock,
			tsNamespace: "operator-ns",
		}
		esrr := &egressSvcsReadinessReconciler{
			Client:      fc,
			logger:      zl.Sugar(),
			clock:       clock,
			tsNamespace: "operator-ns",
		}
		sr := &ServiceReconciler{
			Client: fc,
			ssr: &tailscaleSTSReconciler{
				Client:            fc,
				clients:           tsclient.NewProvider(&fakeTSClient{}),
				defaultTags:       []string{"tag:k8s"},
				operatorNamespace: "operator-ns",
				proxyImage:        "tailscale/tailscale",
			},
			logger:      zl.Sugar(),
			recorder:    record.NewFakeRecorder(10),
			tsNamespace: "operator-ns",
			clock:       clock,
		}

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test",
				Namespace: "default",
				UID:       types.UID("svc-test-uid"),
				Annotations: map[string]string{
					AnnotationTailnetTargetFQDN: "foo.bar.ts.net.",
					AnnotationProxyGroup:        "foo",
				},
			},
			Spec: corev1.ServiceSpec{
				ExternalName: "placeholder",
				Type:         corev1.ServiceTypeExternalName,
				Ports:        []corev1.ServicePort{{Protocol: "TCP", Port: 80, Name: "http"}},
			},
		}
		// A second Service on the same ProxyGroup whose resources must stay intact.
		otherSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "other",
				Namespace: "default",
				UID:       types.UID("svc-other-uid"),
				Annotations: map[string]string{
					AnnotationTailnetTargetFQDN: "other.bar.ts.net.",
					AnnotationProxyGroup:        "foo",
				},
			},
			Spec: corev1.ServiceSpec{
				ExternalName: "placeholder",
				Type:         corev1.ServiceTypeExternalName,
				Ports:        []corev1.ServicePort{{Protocol: "TCP", Port: 443, Name: "https"}},
			},
		}

		mustCreate(t, fc, svc)
		mustCreate(t, fc, otherSvc)
		expectReconciled(t, esr, "default", "test")
		expectReconciled(t, esr, "default", "other")

		clusterIPSvcName := findGenNameForEgressSvcResources(t, fc, svc)
		return fc, esr, sr, esrr, cm, svc, otherSvc, clusterIPSvcName
	}

	t.Run("remove_annotation_then_delete", func(t *testing.T) {
		fc, esr, sr, _, cm, svc, otherSvc, clusterIPSvcName := setup(t, interceptor.Funcs{})
		otherClusterIPSvcName := findGenNameForEgressSvcResources(t, fc, otherSvc)

		// Remove the ProxyGroup annotation and delete the Service.
		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			delete(s.Annotations, AnnotationProxyGroup)
		})
		if err := fc.Delete(t.Context(), svc); err != nil {
			t.Fatalf("deleting Service: %v", err)
		}

		// Fetch current state and verify handlers route cleanup to egressSvcsReconciler,
		// not ServiceReconciler.
		cur := &corev1.Service{}
		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("Service was deleted before egress ProxyGroup cleanup ran: %v", err)
		}
		if reqs := egressSvcsHandler(t.Context(), cur); len(reqs) != 1 || reqs[0].NamespacedName != (types.NamespacedName{Namespace: "default", Name: "test"}) {
			t.Fatalf("egressSvcsHandler() = %v, want reconcile request for default/test", reqs)
		}
		if reqs := serviceHandler(t.Context(), cur); len(reqs) != 0 {
			t.Fatalf("serviceHandler() = %v, want nil while egress ProxyGroup cleanup is pending", reqs)
		}

		// Even if ServiceReconciler runs first, it must not remove the finalizer
		// or allow the Service to be deleted before egressSvcsReconciler cleans up.
		expectReconciled(t, sr, "default", "test")
		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("ServiceReconciler allowed Service deletion before egress ProxyGroup cleanup: %v", err)
		}

		// egressSvcsReconciler cleans up ConfigMap entry, ClusterIP Service,
		// EndpointSlice, and removes the finalizer so Kubernetes deletes the Service.
		expectReconciled(t, esr, "default", "test")
		expectMissing[corev1.Service](t, fc, "default", "test")
		expectMissing[corev1.Service](t, fc, "operator-ns", clusterIPSvcName)
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", fmt.Sprintf("%s-ipv4", clusterIPSvcName))
		mustNotHaveConfigForSvc(t, fc, svc, cm)

		// Unrelated Service on the same ProxyGroup must remain untouched.
		mustGetClusterIPSvc(t, fc, otherClusterIPSvcName)
		mustGetEndpointSlice(t, fc, fmt.Sprintf("%s-ipv4", otherClusterIPSvcName))
		otherClusterSvc := mustGetClusterIPSvc(t, fc, otherClusterIPSvcName)
		mustHaveConfigForSvc(t, fc, otherSvc, otherClusterSvc, cm, zap.Must(zap.NewDevelopment()))
	})

	t.Run("remove_annotation_switch_to_standalone", func(t *testing.T) {
		fc, esr, sr, esrr, cm, svc, otherSvc, clusterIPSvcName := setup(t, interceptor.Funcs{})
		otherClusterIPSvcName := findGenNameForEgressSvcResources(t, fc, otherSvc)

		// Also set EgressSvcReady as readiness reconciler would have.
		expectReconciled(t, esrr, "default", "test")

		// Remove only the ProxyGroup annotation, keeping tailnet-fqdn to switch to standalone.
		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			delete(s.Annotations, AnnotationProxyGroup)
		})

		cur := &corev1.Service{}
		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("getting Service: %v", err)
		}
		if reqs := egressSvcsHandler(t.Context(), cur); len(reqs) != 1 {
			t.Fatalf("egressSvcsHandler() = %v, want 1 request", reqs)
		}
		if reqs := serviceHandler(t.Context(), cur); len(reqs) != 0 {
			t.Fatalf("serviceHandler() = %v, want nil while egress ProxyGroup cleanup is pending", reqs)
		}

		// ServiceReconciler running early must wait and not touch the ClusterIP Service.
		expectReconciled(t, sr, "default", "test")
		if got := mustGetClusterIPSvc(t, fc, clusterIPSvcName); got.Spec.Type != corev1.ServiceTypeClusterIP || got.Spec.ClusterIP == "None" {
			t.Fatalf("ServiceReconciler mutated ProxyGroup ClusterIP Service before cleanup: %+v", got.Spec)
		}

		// egressSvcsReconciler cleans up all ProxyGroup resources, conditions, and its finalizer.
		expectReconciled(t, esr, "default", "test")
		expectMissing[corev1.Service](t, fc, "operator-ns", clusterIPSvcName)
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", fmt.Sprintf("%s-ipv4", clusterIPSvcName))
		mustNotHaveConfigForSvc(t, fc, svc, cm)

		// Readiness reconciler must not re-add EgressSvcReady after annotation removal.
		expectReconciled(t, esrr, "default", "test")

		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("getting Service: %v", err)
		}
		for _, condType := range []tsapi.ConditionType{tsapi.EgressSvcValid, tsapi.EgressSvcConfigured, tsapi.EgressSvcReady} {
			if c := tsoperator.GetServiceCondition(cur, condType); c != nil {
				t.Fatalf("condition %s still present after ProxyGroup cleanup: %+v", condType, c)
			}
		}
		if len(cur.Finalizers) != 0 {
			t.Fatalf("finalizers = %v, want empty after ProxyGroup cleanup", cur.Finalizers)
		}

		// Now serviceHandler enqueues the Service and ServiceReconciler cleanly
		// provisions a standalone egress proxy.
		if reqs := serviceHandler(t.Context(), cur); len(reqs) != 1 {
			t.Fatalf("serviceHandler() = %v, want 1 request after ProxyGroup cleanup", reqs)
		}
		expectReconciled(t, sr, "default", "test")

		sts, err := getSingleObject[appsv1.StatefulSet](t.Context(), fc, "operator-ns", childResourceLabels("test", "default", "svc"))
		if err != nil || sts == nil {
			t.Fatalf("expected standalone StatefulSet to be provisioned, got sts=%v err=%v", sts, err)
		}
		hsvc, err := getSingleObject[corev1.Service](t.Context(), fc, "operator-ns", childResourceLabels("test", "default", "svc"))
		if err != nil || hsvc == nil || hsvc.Spec.ClusterIP != "None" {
			t.Fatalf("expected standalone headless Service, got hsvc=%v err=%v", hsvc, err)
		}
		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("getting Service: %v", err)
		}
		if !slices.Contains(cur.Finalizers, FinalizerName) {
			t.Fatalf("standalone Service finalizers = %v, want to contain %q", cur.Finalizers, FinalizerName)
		}
		wantExternalName := fmt.Sprintf("%s.operator-ns.svc.cluster.local", hsvc.Name)
		if cur.Spec.ExternalName != wantExternalName {
			t.Fatalf("ExternalName = %q, want %q", cur.Spec.ExternalName, wantExternalName)
		}

		// Unrelated Service on the same ProxyGroup must remain untouched.
		mustGetClusterIPSvc(t, fc, otherClusterIPSvcName)
		mustGetEndpointSlice(t, fc, fmt.Sprintf("%s-ipv4", otherClusterIPSvcName))
	})

	t.Run("remove_annotation_and_target_unexpose", func(t *testing.T) {
		fc, esr, sr, _, cm, svc, _, clusterIPSvcName := setup(t, interceptor.Funcs{})

		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			delete(s.Annotations, AnnotationProxyGroup)
			delete(s.Annotations, AnnotationTailnetTargetFQDN)
		})

		expectReconciled(t, sr, "default", "test")
		expectReconciled(t, esr, "default", "test")

		expectMissing[corev1.Service](t, fc, "operator-ns", clusterIPSvcName)
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", fmt.Sprintf("%s-ipv4", clusterIPSvcName))
		mustNotHaveConfigForSvc(t, fc, svc, cm)

		cur := &corev1.Service{}
		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("getting Service: %v", err)
		}
		if len(cur.Finalizers) != 0 {
			t.Fatalf("finalizers = %v, want empty", cur.Finalizers)
		}
	})

	t.Run("legacy_finalizer_cleanup_on_annotation_removed", func(t *testing.T) {
		fc, esr, sr, _, cm, svc, _, clusterIPSvcName := setup(t, interceptor.Funcs{})

		// Simulate a Service provisioned by an older operator carrying only the
		// legacy shared tailscale.com/finalizer alongside EgressSvcConfigured.
		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			s.Finalizers = []string{FinalizerName}
			delete(s.Annotations, AnnotationProxyGroup)
		})
		if err := fc.Delete(t.Context(), svc); err != nil {
			t.Fatalf("deleting Service: %v", err)
		}

		cur := &corev1.Service{}
		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("getting Service: %v", err)
		}
		if reqs := egressSvcsHandler(t.Context(), cur); len(reqs) != 1 {
			t.Fatalf("egressSvcsHandler() = %v, want 1 request for legacy egress Service", reqs)
		}
		expectReconciled(t, sr, "default", "test")
		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("ServiceReconciler deleted legacy egress Service before cleanup: %v", err)
		}

		expectReconciled(t, esr, "default", "test")
		expectMissing[corev1.Service](t, fc, "default", "test")
		expectMissing[corev1.Service](t, fc, "operator-ns", clusterIPSvcName)
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", fmt.Sprintf("%s-ipv4", clusterIPSvcName))
		mustNotHaveConfigForSvc(t, fc, svc, cm)
	})

	t.Run("cleanup_retry_after_endpointslice_delete_error", func(t *testing.T) {
		failEPSDelete := true
		fc, esr, _, _, cm, svc, _, clusterIPSvcName := setup(t, interceptor.Funcs{
			DeleteAllOf: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
				if _, ok := obj.(*discoveryv1.EndpointSlice); ok && failEPSDelete {
					return errors.New("injected EndpointSlice delete error")
				}
				return c.DeleteAllOf(ctx, obj, opts...)
			},
		})

		mustUpdate(t, fc, "default", "test", func(s *corev1.Service) {
			delete(s.Annotations, AnnotationProxyGroup)
		})
		if err := fc.Delete(t.Context(), svc); err != nil {
			t.Fatalf("deleting Service: %v", err)
		}

		// First reconcile fails on EndpointSlice delete; finalizer must stay.
		if _, err := esr.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "default", Name: "test"}}); err == nil {
			t.Fatalf("expected error from first cleanup reconcile, got nil")
		}
		cur := &corev1.Service{}
		if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, cur); err != nil {
			t.Fatalf("Service deleted despite cleanup error: %v", err)
		}
		if len(cur.Finalizers) == 0 {
			t.Fatalf("finalizer was removed despite EndpointSlice delete error")
		}

		// Retry succeeds and finishes cleanup.
		failEPSDelete = false
		expectReconciled(t, esr, "default", "test")
		expectMissing[corev1.Service](t, fc, "default", "test")
		expectMissing[corev1.Service](t, fc, "operator-ns", clusterIPSvcName)
		expectMissing[discoveryv1.EndpointSlice](t, fc, "operator-ns", fmt.Sprintf("%s-ipv4", clusterIPSvcName))
		mustNotHaveConfigForSvc(t, fc, svc, cm)
	})
}

// TestEgressServiceMigratesLegacyFinalizer verifies that a Service carrying the
// legacy shared tailscale.com/finalizer (set by an older operator) is migrated
// to the ProxyGroup-encoded egress finalizer when no standalone proxy exists,
// and retains tailscale.com/finalizer when a standalone StatefulSet exists.
func TestEgressServiceMigratesLegacyFinalizer(t *testing.T) {
	for _, tt := range []struct {
		name             string
		hasStandaloneSTS bool
		wantFinalizers   []string
	}{
		{
			name:             "no_standalone_proxy_migrates_legacy_finalizer",
			hasStandaloneSTS: false,
			wantFinalizers:   []string{"foo.tailscale.com/egress-svc-pg-finalizer"},
		},
		{
			name:             "with_standalone_proxy_keeps_standalone_finalizer",
			hasStandaloneSTS: true,
			wantFinalizers:   []string{FinalizerName, "foo.tailscale.com/egress-svc-pg-finalizer"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pg := &tsapi.ProxyGroup{
				TypeMeta:   metav1.TypeMeta{Kind: "ProxyGroup", APIVersion: "tailscale.com/v1alpha1"},
				ObjectMeta: metav1.ObjectMeta{Name: "foo", UID: types.UID("pg-uid")},
				Spec:       tsapi.ProxyGroupSpec{Replicas: pointer.To[int32](1), Type: tsapi.ProxyGroupTypeEgress},
			}
			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: pgEgressCMName("foo"), Namespace: "operator-ns"},
			}
			objs := []client.Object{pg, cm}
			if tt.hasStandaloneSTS {
				objs = append(objs, &appsv1.StatefulSet{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "ts-test-standalone",
						Namespace: "operator-ns",
						Labels:    childResourceLabels("test", "default", "svc"),
					},
				})
			}
			zl := zap.Must(zap.NewDevelopment())
			clock := tstest.NewClock(tstest.ClockOpts{})
			tsoperator.SetProxyGroupCondition(pg, tsapi.ProxyGroupAvailable, metav1.ConditionTrue, "Ready", "Ready", pg.Generation, clock, zl.Sugar())

			fc := fake.NewClientBuilder().
				WithScheme(tsapi.GlobalScheme).
				WithObjects(objs...).
				WithStatusSubresource(pg, &corev1.Service{}).
				WithInterceptorFuncs(interceptor.Funcs{Create: clusterIPInterceptor("10.96.0.1")}).
				Build()
			esr := &egressSvcsReconciler{
				Client:      fc,
				logger:      zl.Sugar(),
				recorder:    record.NewFakeRecorder(10),
				clock:       clock,
				tsNamespace: "operator-ns",
			}
			svc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "test",
					Namespace:  "default",
					UID:        types.UID("svc-uid"),
					Finalizers: []string{FinalizerName},
					Annotations: map[string]string{
						AnnotationTailnetTargetFQDN: "foo.bar.ts.net.",
						AnnotationProxyGroup:        "foo",
					},
				},
				Spec: corev1.ServiceSpec{
					ExternalName: "placeholder",
					Type:         corev1.ServiceTypeExternalName,
					Ports:        []corev1.ServicePort{{Protocol: "TCP", Port: 80}},
				},
			}
			mustCreate(t, fc, svc)
			expectReconciled(t, esr, "default", "test")

			got := &corev1.Service{}
			if err := fc.Get(t.Context(), types.NamespacedName{Namespace: "default", Name: "test"}, got); err != nil {
				t.Fatalf("getting Service: %v", err)
			}
			if diff := cmp.Diff(got.Finalizers, tt.wantFinalizers); diff != "" {
				t.Fatalf("finalizers mismatch (-got +want):\n%s", diff)
			}
		})
	}
}

func TestProxyGroupsFromEgressServiceFinalizers(t *testing.T) {
	for _, tt := range []struct {
		name       string
		finalizers []string
		want       []string
	}{
		{"encoded", []string{"foo.tailscale.com/egress-svc-pg-finalizer"}, []string{"foo"}},
		{"multiple", []string{"pg1.tailscale.com/egress-svc-pg-finalizer", "pg2.tailscale.com/egress-svc-pg-finalizer"}, []string{"pg1", "pg2"}},
		{"bare", []string{egressSvcPGFinalizerName}, nil},
		{"standalone_only", []string{FinalizerName}, nil},
		{"empty", nil, nil},
		{"mixed", []string{FinalizerName, "my-pg.tailscale.com/egress-svc-pg-finalizer"}, []string{"my-pg"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Finalizers: tt.finalizers}}
			if diff := cmp.Diff(proxyGroupsFromEgressServiceFinalizers(svc), tt.want); diff != "" {
				t.Errorf("proxyGroupsFromEgressServiceFinalizers() mismatch (-got +want):\n%s", diff)
			}
		})
	}
}
