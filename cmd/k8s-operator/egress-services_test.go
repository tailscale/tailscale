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
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	tsoperator "tailscale.com/k8s-operator"
	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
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
	svc.ObjectMeta.Finalizers = []string{"tailscale.com/finalizer"}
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
