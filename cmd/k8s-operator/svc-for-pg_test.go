// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"tailscale.com/client/tailscale/v2"

	"tailscale.com/ipn"
	tsoperator "tailscale.com/k8s-operator"
	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/k8s-operator/reconciler/tailscaled"
	"tailscale.com/k8s-operator/tsclient"
	"tailscale.com/kube/ingressservices"
	"tailscale.com/kube/kubetypes"
	"tailscale.com/tstest"
	"tailscale.com/util/mak"
)

func TestServicePGReconciler(t *testing.T) {
	svcPGR, stateSecret, fc, ft, _ := setupServiceTest(t)
	svcs := []*corev1.Service{}
	config := []string{}
	for i := range 4 {
		svc, _ := setupTestService(t, fmt.Sprintf("test-svc-%d", i), "", fmt.Sprintf("1.2.3.%d", i), fc, stateSecret)
		svcs = append(svcs, svc)

		// Verify initial reconciliation
		expectReconciled(t, svcPGR, "default", svc.Name)

		config = append(config, fmt.Sprintf("svc:default-%s", svc.Name))
		verifyTailscaleService(t, ft, fmt.Sprintf("svc:default-%s", svc.Name), []string{"do-not-validate"})
		verifyTailscaledConfig(t, fc, "test-pg", config)
	}

	for i, svc := range svcs {
		if err := fc.Delete(context.Background(), svc); err != nil {
			t.Fatalf("deleting Service: %v", err)
		}

		expectReconciled(t, svcPGR, "default", svc.Name)

		// Verify the ConfigMap was cleaned up
		cm := &corev1.ConfigMap{}
		if err := fc.Get(context.Background(), types.NamespacedName{
			Name:      "test-pg-ingress-config",
			Namespace: "operator-ns",
		}, cm); err != nil {
			t.Fatalf("getting ConfigMap: %v", err)
		}

		cfgs := ingressservices.Configs{}
		if err := json.Unmarshal(cm.BinaryData[ingressservices.IngressConfigKey], &cfgs); err != nil {
			t.Fatalf("unmarshaling serve config: %v", err)
		}

		if len(cfgs) > len(svcs)-(i+1) {
			t.Error("serve config not cleaned up")
		}

		config = removeEl(config, fmt.Sprintf("svc:default-%s", svc.Name))
		verifyTailscaledConfig(t, fc, "test-pg", config)
	}
}

func TestServicePGReconciler_UpdateHostname(t *testing.T) {
	svcPGR, stateSecret, fc, ft, _ := setupServiceTest(t)

	cip := "4.1.6.7"
	svc, _ := setupTestService(t, "test-service", "", cip, fc, stateSecret)

	expectReconciled(t, svcPGR, "default", svc.Name)

	verifyTailscaleService(t, ft, fmt.Sprintf("svc:default-%s", svc.Name), []string{"do-not-validate"})
	verifyTailscaledConfig(t, fc, "test-pg", []string{fmt.Sprintf("svc:default-%s", svc.Name)})

	hostname := "foobarbaz"
	mustUpdate(t, fc, svc.Namespace, svc.Name, func(s *corev1.Service) {
		mak.Set(&s.Annotations, AnnotationHostname, hostname)
	})

	// NOTE: we need to update the ingress config Secret because there is no containerboot in the fake proxy Pod
	updateIngressConfigSecret(t, fc, stateSecret, hostname, cip)
	expectReconciled(t, svcPGR, "default", svc.Name)

	verifyTailscaleService(t, ft, fmt.Sprintf("svc:%s", hostname), []string{"do-not-validate"})
	verifyTailscaledConfig(t, fc, "test-pg", []string{fmt.Sprintf("svc:%s", hostname)})

	_, err := ft.VIPServices().Get(context.Background(), fmt.Sprintf("svc:default-%s", svc.Name))
	if err == nil {
		t.Fatalf("svc:default-%s not cleaned up", svc.Name)
	}
	if !tailscale.IsNotFound(err) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func setupServiceTest(t *testing.T) (*HAServiceReconciler, *corev1.Secret, client.Client, *fakeTSClient, *tstest.Clock) {
	// Pre-create the ProxyGroup
	pg := &tsapi.ProxyGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "test-pg",
			Generation: 1,
		},
		Spec: tsapi.ProxyGroupSpec{
			Type: tsapi.ProxyGroupTypeIngress,
		},
	}

	// Pre-create the ConfigMap for the ProxyGroup
	pgConfigMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pg-ingress-config",
			Namespace: "operator-ns",
		},
		BinaryData: map[string][]byte{
			"serve-config.json": []byte(`{"Services":{}}`),
		},
	}

	// Pre-create a config Secret for the ProxyGroup
	pgCfgSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pgConfigSecretName("test-pg", 0),
			Namespace: "operator-ns",
			Labels:    pgSecretLabels("test-pg", kubetypes.LabelSecretTypeConfig),
		},
		Data: map[string][]byte{
			tsoperator.TailscaledConfigFileName(pgMinCapabilityVersion): []byte(`{"Version":""}`),
		},
	}

	pgStateSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pg-0",
			Namespace: "operator-ns",
		},
		Data: map[string][]byte{},
	}

	pgPod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pg-0",
			Namespace: "operator-ns",
		},
		Status: corev1.PodStatus{
			PodIPs: []corev1.PodIP{
				{
					IP: "4.3.2.1",
				},
			},
		},
	}

	fc := fake.NewClientBuilder().
		WithScheme(tsapi.GlobalScheme).
		WithObjects(pg, pgCfgSecret, pgConfigMap, pgPod, pgStateSecret).
		WithStatusSubresource(pg).
		WithIndex(new(corev1.Service), indexIngressProxyGroup, indexPGIngresses).
		Build()

	// Set ProxyGroup status to ready
	pg.Status.Conditions = []metav1.Condition{
		{
			Type:               string(tsapi.ProxyGroupAvailable),
			Status:             metav1.ConditionTrue,
			ObservedGeneration: 1,
		},
	}
	if err := fc.Status().Update(context.Background(), pg); err != nil {
		t.Fatal(err)
	}

	ft := &fakeTSClient{
		vipServices: make(map[string]tailscale.VIPService),
	}
	zl, err := zap.NewDevelopment()
	if err != nil {
		t.Fatal(err)
	}

	cl := tstest.NewClock(tstest.ClockOpts{})
	svcPGR := &HAServiceReconciler{
		Client:      fc,
		clients:     tsclient.NewProvider(ft),
		clock:       cl,
		defaultTags: []string{"tag:k8s"},
		tsNamespace: "operator-ns",
		logger:      zl.Sugar(),
		recorder:    record.NewFakeRecorder(10),
	}

	return svcPGR, pgStateSecret, fc, ft, cl
}

func TestValidateService(t *testing.T) {
	// Test that no more than one Kubernetes Service in a cluster refers to the same Tailscale Service.
	pgr, _, lc, _, cl := setupServiceTest(t)
	svc := &corev1.Service{
		TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "my-app",
			Namespace: "ns-1",
			UID:       types.UID("1234-UID"),
			Annotations: map[string]string{
				"tailscale.com/proxy-group": "test-pg",
				"tailscale.com/hostname":    "my-app",
			},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP:         "1.2.3.4",
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: new("tailscale"),
		},
	}
	svc2 := &corev1.Service{
		TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "my-app2",
			Namespace: "ns-2",
			UID:       types.UID("1235-UID"),
			Annotations: map[string]string{
				"tailscale.com/proxy-group": "test-pg",
				"tailscale.com/hostname":    "my-app",
			},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP:         "1.2.3.5",
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: new("tailscale"),
		},
	}
	wantSvc := &corev1.Service{
		ObjectMeta: svc.ObjectMeta,
		TypeMeta:   svc.TypeMeta,
		Spec:       svc.Spec,
		Status: corev1.ServiceStatus{
			Conditions: []metav1.Condition{
				{
					Type:               string(tsapi.IngressSvcValid),
					Status:             metav1.ConditionFalse,
					Reason:             reasonIngressSvcInvalid,
					LastTransitionTime: metav1.NewTime(cl.Now().Truncate(time.Second)),
					Message:            `found duplicate Service "ns-2/my-app2" for hostname "my-app" - multiple HA Services for the same hostname on the same tailnet are not allowed`,
				},
			},
		},
	}

	mustCreate(t, lc, svc)
	mustCreate(t, lc, svc2)
	expectReconciled(t, pgr, svc.Namespace, svc.Name)
	expectEqual(t, lc, wantSvc)
}

// Regression test for #20069. The pre-fix duplicate-hostname check scanned
// every Service with shouldExpose=true, which meant a Service exposed on
// one tailnet via the single-proxy path (svc.go) would block a ProxyGroup
// ingress Service for the same hostname on a different tailnet. The
// ProxyGroup path's validateService must skip Services that aren't
// themselves managed by a ProxyGroup.
func TestValidateService_SingleProxyServiceDoesNotCollideWithProxyGroup(t *testing.T) {
	pgr, _, lc, _, _ := setupServiceTest(t)
	// Service exposed via the single-proxy path: tailscale.com/expose=true
	// and no tailscale.com/proxy-group annotation. Its hostname matches
	// the ProxyGroup-managed Service below, but it lives in a different
	// reconciler entirely and must not be flagged as a duplicate.
	singleProxySvc := &corev1.Service{
		TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "single-proxy",
			Namespace: "ns-1",
			UID:       types.UID("single-proxy-uid"),
			Annotations: map[string]string{
				"tailscale.com/expose":   "true",
				"tailscale.com/hostname": "my-app",
			},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: "1.2.3.4",
			Type:      corev1.ServiceTypeClusterIP,
		},
	}
	// ProxyGroup-managed Service for the same hostname.
	pgSvc := &corev1.Service{
		TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pg-svc",
			Namespace: "ns-2",
			UID:       types.UID("pg-svc-uid"),
			Annotations: map[string]string{
				"tailscale.com/proxy-group": "test-pg",
				"tailscale.com/hostname":    "my-app",
			},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP:         "1.2.3.5",
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: new("tailscale"),
		},
	}

	mustCreate(t, lc, singleProxySvc)
	mustCreate(t, lc, pgSvc)
	expectReconciled(t, pgr, pgSvc.Namespace, pgSvc.Name)

	got := &corev1.Service{}
	if err := lc.Get(context.Background(), client.ObjectKeyFromObject(pgSvc), got); err != nil {
		t.Fatalf("get Service: %v", err)
	}
	for _, c := range got.Status.Conditions {
		if c.Type == string(tsapi.IngressSvcValid) && c.Status == metav1.ConditionFalse {
			t.Fatalf("ProxyGroup Service flagged invalid by a single-proxy Service on a different tailnet: %s", c.Message)
		}
	}
}

// Regression test for #20069. Two ProxyGroup-managed Services with the same
// hostname but joined to different tailnets each have their own DNS
// namespace and must not be flagged as duplicates. The Service being
// reconciled here is on the default tailnet (so it uses the configured
// fake tsclient); the conflicting Service already exists in-cluster on
// a different tailnet and must be skipped by the duplicate check.
func TestValidateService_DifferentTailnetDoesNotCollide(t *testing.T) {
	pgr, _, lc, _, _ := setupServiceTest(t)
	// Pre-create a ProxyGroup joined to a different tailnet.
	secondaryPG := &tsapi.ProxyGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "secondary-pg",
			Generation: 1,
		},
		Spec: tsapi.ProxyGroupSpec{
			Type:    tsapi.ProxyGroupTypeIngress,
			Tailnet: "secondary",
		},
	}
	if err := lc.Create(context.Background(), secondaryPG); err != nil {
		t.Fatalf("create secondary ProxyGroup: %v", err)
	}
	// Pre-existing Service on the secondary tailnet with the conflicting hostname.
	otherTailnetSvc := &corev1.Service{
		TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "other-tailnet-svc",
			Namespace: "ns-2",
			UID:       types.UID("other-tailnet-svc-uid"),
			Annotations: map[string]string{
				"tailscale.com/proxy-group": "secondary-pg",
				"tailscale.com/hostname":    "my-app",
			},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP:         "1.2.3.5",
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: new("tailscale"),
		},
	}
	mustCreate(t, lc, otherTailnetSvc)

	// Service being reconciled: same hostname, default tailnet ProxyGroup.
	primarySvc := &corev1.Service{
		TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "primary-svc",
			Namespace: "ns-1",
			UID:       types.UID("primary-svc-uid"),
			Annotations: map[string]string{
				"tailscale.com/proxy-group": "test-pg",
				"tailscale.com/hostname":    "my-app",
			},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP:         "1.2.3.4",
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: new("tailscale"),
		},
	}
	mustCreate(t, lc, primarySvc)
	expectReconciled(t, pgr, primarySvc.Namespace, primarySvc.Name)

	got := &corev1.Service{}
	if err := lc.Get(context.Background(), client.ObjectKeyFromObject(primarySvc), got); err != nil {
		t.Fatalf("get Service: %v", err)
	}
	for _, c := range got.Status.Conditions {
		if c.Type == string(tsapi.IngressSvcValid) && c.Status == metav1.ConditionFalse {
			t.Fatalf("ProxyGroup Service flagged invalid by a Service on a different tailnet with the same hostname: %s", c.Message)
		}
	}
}

// TestServicePGReconciler_DoesNotTakeOverIngressTailscaleService is a
// test for #22306. An HA Ingress and an HA Service that resolve to
// the same hostname share one Tailscale Service. The HA Ingress reconciler
// marks it as owned by this operator only, with no information about the
// owning resource, so the HA Service reconciler must not treat it as its own.
func TestServicePGReconciler_DoesNotTakeOverIngressTailscaleService(t *testing.T) {
	for _, tt := range []struct {
		name string
		tags []string
	}{
		{name: "same_tags"},
		{name: "different_tags", tags: []string{"tag:other"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pgr, stateSecret, fc, ft, _ := setupServiceTest(t)
			pgr.operatorID = "operator-1"
			ctx := t.Context()

			// An HA Ingress with the TLS host "default-my-app" exists as well.
			pgr.ingressClassName = "tailscale"
			mustCreate(t, fc, &networkingv1.Ingress{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "my-ingress",
					Namespace:   "default",
					UID:         types.UID("my-ingress-uid"),
					Annotations: map[string]string{AnnotationProxyGroup: "test-pg"},
				},
				Spec: networkingv1.IngressSpec{
					IngressClassName: new("tailscale"),
					TLS:              []networkingv1.IngressTLS{{Hosts: []string{"default-my-app"}}},
				},
			})

			const tsSvcName = "svc:default-my-app"

			tags := tt.tags
			if tags == nil {
				tags = pgr.defaultTags
			}
			// The Tailscale Service as an HA Ingress with the TLS host
			// "default-my-app" leaves it: owned by this operator, serving HTTPS.
			owner, err := json.Marshal(ownerAnnotationValue{
				OwnerRefs: []OwnerRef{{OperatorID: pgr.operatorID}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := ft.VIPServices().CreateOrUpdate(ctx, tailscale.VIPService{
				Name:        tsSvcName,
				Tags:        tags,
				Ports:       []string{"tcp:443"},
				Annotations: map[string]string{ownerAnnotation: string(owner)},
			}); err != nil {
				t.Fatal(err)
			}
			seeded, err := ft.VIPServices().Get(ctx, tsSvcName)
			if err != nil {
				t.Fatal(err)
			}
			wantPorts, wantTags, wantOwner := slices.Clone(seeded.Ports), slices.Clone(seeded.Tags), seeded.Annotations[ownerAnnotation]

			// An HA Service whose hostname is "default-my-app" as well.
			svc, _ := setupTestService(t, "my-app", "", "4.3.2.1", fc, stateSecret)
			expectReconciled(t, pgr, svc.Namespace, svc.Name)

			got := &corev1.Service{}
			if err := fc.Get(ctx, client.ObjectKeyFromObject(svc), got); err != nil {
				t.Fatalf("getting Service: %v", err)
			}
			if !slices.ContainsFunc(got.Status.Conditions, func(c metav1.Condition) bool {
				return c.Type == string(tsapi.IngressSvcValid) && c.Status == metav1.ConditionFalse && c.Reason == reasonIngressSvcInvalid
			}) {
				t.Errorf("HA Service was not rejected; conditions: %+v", got.Status.Conditions)
			}

			fr := pgr.recorder.(*record.FakeRecorder)
			var events []string
			for done := false; !done; {
				select {
				case ev := <-fr.Events:
					events = append(events, ev)
				default:
					done = true
				}
			}
			if !slices.ContainsFunc(events, func(ev string) bool {
				return strings.HasPrefix(ev, corev1.EventTypeWarning+" ") && strings.Contains(ev, "default-my-app")
			}) {
				t.Errorf("no warning event mentioning the hostname; events: %q", events)
			}

			// The Ingress's Tailscale Service is left untouched.
			after, err := ft.VIPServices().Get(ctx, tsSvcName)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(after.Ports, wantPorts) || !slices.Equal(after.Tags, wantTags) || after.Annotations[ownerAnnotation] != wantOwner {
				t.Errorf("Tailscale Service was modified: ports %v -> %v, tags %v -> %v", wantPorts, after.Ports, wantTags, after.Tags)
			}

			// The HA Service's VIP-to-ClusterIP mapping is not written into the
			// ProxyGroup's ingress config, which would make the proxies add L3
			// forwarding rules for the Ingress's VIP.
			_, cfgs, err := ingressSvcsConfigs(ctx, fc, "test-pg", "operator-ns")
			if err != nil {
				t.Fatal(err)
			}
			if len(cfgs) != 0 {
				t.Errorf("ingress config was modified: %v", cfgs)
			}

			// Nothing is advertised by the proxies.
			verifyTailscaledConfig(t, fc, "test-pg", nil)
		})
	}
}

// TestValidateService_HAIngressOnOtherProxyGroup tests that an HA Service
// is rejected for sharing a hostname with an HA Ingress on another
// ProxyGroup only if both ProxyGroups are on the same tailnet.
func TestValidateService_HAIngressOnOtherProxyGroup(t *testing.T) {
	for _, tt := range []struct {
		name        string
		tailnet     string // tailnet of the ProxyGroup the HA Ingress is on; "" is the default tailnet that test-pg is on
		wantInvalid bool
	}{
		{name: "different_tailnet_does_not_collide", tailnet: "secondary"},
		{name: "same_tailnet_collides", wantInvalid: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pgr, _, fc, ft, _ := setupServiceTest(t)
			pgr.ingressClassName = "tailscale"
			mustCreate(t, fc, &tsapi.ProxyGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "other-pg", Generation: 1},
				Spec: tsapi.ProxyGroupSpec{
					Type:    tsapi.ProxyGroupTypeIngress,
					Tailnet: tt.tailnet,
				},
			})
			// An HA Ingress on the other ProxyGroup with the conflicting hostname.
			mustCreate(t, fc, &networkingv1.Ingress{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "other-ingress",
					Namespace:   "ns-2",
					UID:         types.UID("other-ingress-uid"),
					Annotations: map[string]string{AnnotationProxyGroup: "other-pg"},
				},
				Spec: networkingv1.IngressSpec{
					IngressClassName: new("tailscale"),
					TLS:              []networkingv1.IngressTLS{{Hosts: []string{"my-app"}}},
				},
			})
			// The Service being reconciled: same hostname, on the default ProxyGroup.
			svc := &corev1.Service{
				TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "primary-svc",
					Namespace: "ns-1",
					UID:       types.UID("primary-svc-uid"),
					Annotations: map[string]string{
						"tailscale.com/proxy-group": "test-pg",
						"tailscale.com/hostname":    "my-app",
					},
				},
				Spec: corev1.ServiceSpec{
					ClusterIP:         "1.2.3.4",
					Type:              corev1.ServiceTypeLoadBalancer,
					LoadBalancerClass: new("tailscale"),
				},
			}
			mustCreate(t, fc, svc)
			expectReconciled(t, pgr, svc.Namespace, svc.Name)

			got := &corev1.Service{}
			if err := fc.Get(t.Context(), client.ObjectKeyFromObject(svc), got); err != nil {
				t.Fatalf("get Service: %v", err)
			}
			var invalidReason string
			for _, c := range got.Status.Conditions {
				if c.Type == string(tsapi.IngressSvcValid) && c.Status == metav1.ConditionFalse {
					invalidReason = c.Reason
				}
			}
			if gotInvalid := invalidReason != ""; gotInvalid != tt.wantInvalid {
				t.Errorf("Service invalid = %v, want %v; conditions: %+v", gotInvalid, tt.wantInvalid, got.Status.Conditions)
			}
			if tt.wantInvalid && invalidReason != reasonIngressSvcInvalid {
				t.Errorf("invalid reason = %q, want %q", invalidReason, reasonIngressSvcInvalid)
			}
			// A rejected Service creates no Tailscale Service; an accepted one does.
			_, err := ft.VIPServices().Get(t.Context(), "svc:my-app")
			if created := err == nil; created == tt.wantInvalid {
				t.Errorf("Tailscale Service created = %v, want %v", created, !tt.wantInvalid)
			}
		})
	}
}

// TestValidateService_IgnoresNonHAIngress tests that an Ingress that the HA
// Ingress reconciler doesn't handle doesn't block an HA Service with the
// same hostname.
func TestValidateService_IgnoresNonHAIngress(t *testing.T) {
	for _, tt := range []struct {
		name        string
		class       string
		annotations map[string]string
	}{
		{
			name:        "other_ingress_class",
			class:       "nginx",
			annotations: map[string]string{AnnotationProxyGroup: "test-pg"},
		},
		{
			name:  "no_proxy_group_annotation",
			class: "tailscale",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pgr, _, fc, ft, _ := setupServiceTest(t)
			pgr.ingressClassName = "tailscale"
			mustCreate(t, fc, &networkingv1.Ingress{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "other-ingress",
					Namespace:   "ns-2",
					UID:         types.UID("other-ingress-uid"),
					Annotations: tt.annotations,
				},
				Spec: networkingv1.IngressSpec{
					IngressClassName: new(tt.class),
					TLS:              []networkingv1.IngressTLS{{Hosts: []string{"my-app"}}},
				},
			})
			svc := &corev1.Service{
				TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "primary-svc",
					Namespace: "ns-1",
					UID:       types.UID("primary-svc-uid"),
					Annotations: map[string]string{
						"tailscale.com/proxy-group": "test-pg",
						"tailscale.com/hostname":    "my-app",
					},
				},
				Spec: corev1.ServiceSpec{
					ClusterIP:         "1.2.3.4",
					Type:              corev1.ServiceTypeLoadBalancer,
					LoadBalancerClass: new("tailscale"),
				},
			}
			mustCreate(t, fc, svc)
			expectReconciled(t, pgr, svc.Namespace, svc.Name)

			got := &corev1.Service{}
			if err := fc.Get(t.Context(), client.ObjectKeyFromObject(svc), got); err != nil {
				t.Fatalf("get Service: %v", err)
			}
			for _, c := range got.Status.Conditions {
				if c.Type == string(tsapi.IngressSvcValid) && c.Status == metav1.ConditionFalse {
					t.Errorf("Service was rejected: %+v", c)
				}
			}
			// The Service got provisioned.
			if _, err := ft.VIPServices().Get(t.Context(), "svc:my-app"); err != nil {
				t.Errorf("Tailscale Service not created: %v", err)
			}
		})
	}
}

func TestServicePGReconciler_MultiCluster(t *testing.T) {
	var ft *fakeTSClient
	for i := 0; i <= 10; i++ {
		pgr, stateSecret, fc, fti, _ := setupServiceTest(t)
		if i == 0 {
			ft = fti
		} else {
			pgr.clients = tsclient.NewProvider(ft)
		}

		svc, _ := setupTestService(t, "test-multi-cluster", "", "4.3.2.1", fc, stateSecret)
		expectReconciled(t, pgr, "default", svc.Name)

		tsSvcs, err := ft.VIPServices().List(t.Context())
		if err != nil {
			t.Fatalf("getting Tailscale Service: %v", err)
		}

		if len(tsSvcs) != 1 {
			t.Fatalf("unexpected number of Tailscale Services (%d)", len(tsSvcs))
		}

		for _, svc := range tsSvcs {
			t.Logf("found Tailscale Service with name %q", svc.Name)
		}
	}
}

func TestIgnoreRegularService(t *testing.T) {
	pgr, _, fc, ft, _ := setupServiceTest(t)

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test",
			Namespace: "default",
			// The apiserver is supposed to set the UID, but the fake client
			// doesn't. So, set it explicitly because other code later depends
			// on it being set.
			UID: types.UID("1234-UID"),
			Annotations: map[string]string{
				"tailscale.com/expose": "true",
			},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.20.30.40",
			Type:      corev1.ServiceTypeClusterIP,
		},
	}

	mustCreate(t, fc, svc)
	expectReconciled(t, pgr, "default", "test")

	verifyTailscaledConfig(t, fc, "test-pg", nil)

	tsSvcs, err := ft.VIPServices().List(t.Context())
	if err == nil {
		if len(tsSvcs) > 0 {
			t.Fatal("unexpected Tailscale Services found")
		}
	}
}

func removeEl(s []string, value string) []string {
	result := s[:0]
	for _, v := range s {
		if v != value {
			result = append(result, v)
		}
	}
	return result
}

func updateIngressConfigSecret(t *testing.T, fc client.Client, stateSecret *corev1.Secret, serviceName string, clusterIP string) {
	ingressConfig := ingressservices.Configs{
		fmt.Sprintf("svc:%s", serviceName): ingressservices.Config{
			IPv4Mapping: &ingressservices.Mapping{
				TailscaleServiceIP: netip.MustParseAddr(vipTestIP),
				ClusterIP:          netip.MustParseAddr(clusterIP),
			},
		},
	}

	ingressStatus := ingressservices.Status{
		Configs: ingressConfig,
		PodIPv4: "4.3.2.1",
	}

	icJson, err := json.Marshal(ingressStatus)
	if err != nil {
		t.Fatalf("failed to json marshal ingress config: %s", err.Error())
	}

	mustUpdate(t, fc, stateSecret.Namespace, stateSecret.Name, func(sec *corev1.Secret) {
		mak.Set(&sec.Data, ingressservices.IngressConfigKey, icJson)
	})
}

func setupTestService(t *testing.T, svcName string, hostname string, clusterIP string, fc client.Client, stateSecret *corev1.Secret) (svc *corev1.Service, eps *discoveryv1.EndpointSlice) {
	uid := rand.IntN(100)
	svc = &corev1.Service{
		TypeMeta: metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      svcName,
			Namespace: "default",
			UID:       types.UID(fmt.Sprintf("%d-UID", uid)),
			Annotations: map[string]string{
				"tailscale.com/proxy-group": "test-pg",
			},
		},
		Spec: corev1.ServiceSpec{
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: new("tailscale"),
			ClusterIP:         clusterIP,
			ClusterIPs:        []string{clusterIP},
		},
	}

	eps = &discoveryv1.EndpointSlice{
		TypeMeta: metav1.TypeMeta{Kind: "EndpointSlice", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      svcName,
			Namespace: "default",
			Labels: map[string]string{
				discoveryv1.LabelServiceName: svcName,
			},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{
				Addresses: []string{"4.3.2.1"},
				Conditions: discoveryv1.EndpointConditions{
					Ready: new(true),
				},
			},
		},
	}

	updateIngressConfigSecret(t, fc, stateSecret, fmt.Sprintf("default-%s", svcName), clusterIP)

	mustCreate(t, fc, svc)
	mustCreate(t, fc, eps)

	return svc, eps
}

// TestServicePGReconciler_CleanupOnAnnotationRemoved is a regression test for
// the case where the tailscale.com/proxy-group annotation is removed from a
// Service that was previously exposed on a ProxyGroup. The reconciler must
// clean up the Tailscale Service and remove its finalizer even though the
// annotation (the only in-object record of the ProxyGroup) is gone, otherwise
// the Tailscale Service leaks and the Service wedges forever on delete.
func TestServicePGReconciler_CleanupOnAnnotationRemoved(t *testing.T) {
	svcPGR, stateSecret, fc, ft, _ := setupServiceTest(t)

	svc, _ := setupTestService(t, "test-service", "", "4.1.6.7", fc, stateSecret)
	expectReconciled(t, svcPGR, "default", svc.Name)

	verifyTailscaleService(t, ft, fmt.Sprintf("svc:default-%s", svc.Name), []string{"do-not-validate"})

	// The finalizer must encode the ProxyGroup name so cleanup can recover it
	// once the annotation is gone.
	got := &corev1.Service{}
	if err := fc.Get(t.Context(), types.NamespacedName{Namespace: svc.Namespace, Name: svc.Name}, got); err != nil {
		t.Fatalf("getting Service: %v", err)
	}
	wantFinalizer := "test-pg.tailscale.com/service-pg-finalizer"
	if !slices.Contains(got.Finalizers, wantFinalizer) {
		t.Fatalf("finalizers = %v, want to contain %q", got.Finalizers, wantFinalizer)
	}

	// Remove the ProxyGroup annotation.
	mustUpdate(t, fc, svc.Namespace, svc.Name, func(s *corev1.Service) {
		delete(s.Annotations, AnnotationProxyGroup)
	})
	expectReconciled(t, svcPGR, "default", svc.Name)

	// The Tailscale Service must be cleaned up.
	if _, err := ft.VIPServices().Get(t.Context(), fmt.Sprintf("svc:default-%s", svc.Name)); err == nil {
		t.Fatalf("Tailscale Service svc:default-%s not cleaned up after annotation removal", svc.Name)
	} else if !tailscale.IsNotFound(err) {
		t.Fatalf("unexpected error getting Tailscale Service: %v", err)
	}

	// The finalizer must be removed so the Service does not wedge on delete.
	if err := fc.Get(t.Context(), types.NamespacedName{Namespace: svc.Namespace, Name: svc.Name}, got); err != nil {
		t.Fatalf("getting Service: %v", err)
	}
	if slices.ContainsFunc(got.Finalizers, isServicePGFinalizer) {
		t.Fatalf("service-pg finalizer not removed after annotation removal, finalizers = %v", got.Finalizers)
	}
}

// TestServicePGReconciler_MigratesLegacyFinalizer verifies that a Service
// carrying the bare legacy finalizer (set by an older operator) is migrated to
// the ProxyGroup-encoded finalizer on reconcile, so a later annotation removal
// remains recoverable.
func TestServicePGReconciler_MigratesLegacyFinalizer(t *testing.T) {
	svcPGR, stateSecret, fc, ft, _ := setupServiceTest(t)

	svc, _ := setupTestService(t, "test-service", "", "4.1.6.7", fc, stateSecret)
	mustUpdate(t, fc, svc.Namespace, svc.Name, func(s *corev1.Service) {
		s.Finalizers = append(s.Finalizers, svcPGFinalizerName)
	})

	expectReconciled(t, svcPGR, "default", svc.Name)
	verifyTailscaleService(t, ft, fmt.Sprintf("svc:default-%s", svc.Name), []string{"do-not-validate"})

	got := &corev1.Service{}
	if err := fc.Get(t.Context(), types.NamespacedName{Namespace: svc.Namespace, Name: svc.Name}, got); err != nil {
		t.Fatalf("getting Service: %v", err)
	}
	if slices.Contains(got.Finalizers, svcPGFinalizerName) {
		t.Fatalf("bare legacy finalizer not migrated, finalizers = %v", got.Finalizers)
	}
	wantFinalizer := "test-pg.tailscale.com/service-pg-finalizer"
	if !slices.Contains(got.Finalizers, wantFinalizer) {
		t.Fatalf("finalizers = %v, want to contain %q", got.Finalizers, wantFinalizer)
	}
}

func TestProxyGroupFromServiceFinalizers(t *testing.T) {
	for _, tt := range []struct {
		name       string
		finalizers []string
		wantPG     string
		wantOK     bool
	}{
		{"encoded", []string{"test-pg.tailscale.com/service-pg-finalizer"}, "test-pg", true},
		{"legacy_bare", []string{"tailscale.com/service-pg-finalizer"}, "", true},
		{"none", []string{"tailscale.com/finalizer"}, "", false},
		{"empty", nil, "", false},
		{"encoded_among_others", []string{"tailscale.com/finalizer", "my-pg.tailscale.com/service-pg-finalizer"}, "my-pg", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Finalizers: tt.finalizers}}
			gotPG, gotOK := proxyGroupFromServiceFinalizers(svc)
			if gotPG != tt.wantPG || gotOK != tt.wantOK {
				t.Errorf("proxyGroupFromServiceFinalizers() = (%q, %v), want (%q, %v)", gotPG, gotOK, tt.wantPG, tt.wantOK)
			}
		})
	}
}

// TestServicePGReconciler_OptimisticLockErrorRequeues fails the update to the
// ProxyGroup's ingress config ConfigMap, which the reconciler doesn't watch,
// so a dropped request is only retried by the requeue.
func TestServicePGReconciler_OptimisticLockErrorRequeues(t *testing.T) {
	svcPGR, stateSecret, fc, _, _ := setupServiceTest(t)
	svc, _ := setupTestService(t, "test-svc", "", "1.2.3.4", fc, stateSecret)

	svcPGR.Client = interceptor.NewClient(fc.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if cm, ok := obj.(*corev1.ConfigMap); ok {
				return apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, cm.Name, errors.New(optimisticLockErrorMsg))
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	expectRequeue(t, svcPGR, "default", svc.Name)
}

func TestServicePGReconciler_LoadBalancerAddressFamilies(t *testing.T) {
	const vip6 = "fd7a:115c:a1e0::1234"
	for _, tt := range []struct {
		name       string
		clusterIPs []string
		want       []string
	}{
		{"ipv4", []string{"10.0.0.1"}, []string{vipTestIP}},
		{"ipv6", []string{"fd00::1"}, []string{vip6}},
		{"dual-stack", []string{"10.0.0.1", "fd00::1"}, []string{vipTestIP, vip6}},
		{"ipv6-primary-dual-stack", []string{"fd00::1", "10.0.0.1"}, []string{vipTestIP, vip6}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, state, fc, ft, _ := setupServiceTest(t)
			svc, _ := setupTestService(t, "family-test", "", "10.0.0.1", fc, state)
			expectReconciled(t, r, svc.Namespace, svc.Name)
			serviceName := "svc:default-family-test"
			tsSvc := ft.vipServices[serviceName]
			tsSvc.Addrs = []string{vipTestIP, vip6}
			ft.vipServices[serviceName] = tsSvc
			cfg := ingressservices.Config{}
			mustUpdate(t, fc, svc.Namespace, svc.Name, func(s *corev1.Service) {
				s.Spec.ClusterIP = tt.clusterIPs[0]
				s.Spec.ClusterIPs = tt.clusterIPs
				s.Spec.IPFamilies = nil
				for _, cip := range tt.clusterIPs {
					ip := netip.MustParseAddr(cip)
					if ip.Is4() {
						s.Spec.IPFamilies = append(s.Spec.IPFamilies, corev1.IPv4Protocol)
						cfg.IPv4Mapping = &ingressservices.Mapping{ClusterIP: ip, TailscaleServiceIP: netip.MustParseAddr(vipTestIP)}
					} else {
						s.Spec.IPFamilies = append(s.Spec.IPFamilies, corev1.IPv6Protocol)
						cfg.IPv6Mapping = &ingressservices.Mapping{ClusterIP: ip, TailscaleServiceIP: netip.MustParseAddr(vip6)}
					}
				}
			})
			pr := tailscaled.Prefs{}
			pr.Config.NodeID = "family-test"
			pr.Config.UserProfile.LoginName = "proxy.test.ts.net"
			pr.AdvertiseServices = []string{serviceName}
			profile, err := json.Marshal(pr)
			if err != nil {
				t.Fatal(err)
			}
			mustUpdate(t, fc, state.Namespace, state.Name, func(s *corev1.Secret) {
				s.Labels = pgSecretLabels("test-pg", kubetypes.LabelSecretTypeState)
				mak.Set(&s.Data, string(ipn.CurrentProfileStateKey), []byte("family-profile"))
				mak.Set(&s.Data, "family-profile", profile)
			})
			status := ingressservices.Status{Configs: ingressservices.Configs{serviceName: cfg}, PodIPv4: "4.3.2.1"}
			data, err := json.Marshal(status)
			if err != nil {
				t.Fatal(err)
			}
			mustUpdate(t, fc, state.Namespace, state.Name, func(s *corev1.Secret) {
				mak.Set(&s.Data, ingressservices.IngressConfigKey, data)
			})
			expectReconciled(t, r, svc.Namespace, svc.Name)
			got := new(corev1.Service)
			if err := fc.Get(t.Context(), client.ObjectKeyFromObject(svc), got); err != nil {
				t.Fatal(err)
			}
			var ips []string
			for _, ing := range got.Status.LoadBalancer.Ingress {
				ips = append(ips, ing.IP)
			}
			if !slices.Equal(ips, tt.want) {
				t.Fatalf("status addresses = %v, want %v", ips, tt.want)
			}
			mustUpdate(t, fc, state.Namespace, state.Name, func(s *corev1.Secret) {
				delete(s.Data, string(ipn.CurrentProfileStateKey))
			})
			expectReconciled(t, r, svc.Namespace, svc.Name)
			if err := fc.Get(t.Context(), client.ObjectKeyFromObject(svc), got); err != nil {
				t.Fatal(err)
			}
			if len(got.Status.LoadBalancer.Ingress) != 0 {
				t.Fatalf("unready proxy retained status: %v", got.Status.LoadBalancer.Ingress)
			}
		})
	}
}

func TestServicePGReconciler_ServiceStatus(t *testing.T) {
	for _, svcType := range []corev1.ServiceType{corev1.ServiceTypeLoadBalancer, corev1.ServiceTypeClusterIP, corev1.ServiceTypeNodePort} {
		t.Run(string(svcType), func(t *testing.T) {
			r, state, fc, _, _ := setupServiceTest(t)
			svc, _ := setupTestService(t, "status-test", "", "10.0.0.1", fc, state)
			mustUpdate(t, fc, svc.Namespace, svc.Name, func(s *corev1.Service) {
				s.Spec.Type = svcType
				if svcType != corev1.ServiceTypeLoadBalancer {
					s.Spec.LoadBalancerClass = nil
					mak.Set(&s.Annotations, AnnotationExpose, "true")
				}
			})
			// The fake client does not validate Service status. Match the API
			// server's rejection of load-balancer ingress on other Service types.
			r.Client = interceptor.NewClient(fc.(client.WithWatch), interceptor.Funcs{
				SubResourceUpdate: func(ctx context.Context, c client.Client, subresource string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
					if s, ok := obj.(*corev1.Service); ok && subresource == "status" && s.Spec.Type != corev1.ServiceTypeLoadBalancer && len(s.Status.LoadBalancer.Ingress) != 0 {
						return apierrors.NewInvalid(corev1.SchemeGroupVersion.WithKind("Service").GroupKind(), s.Name, field.ErrorList{
							field.Forbidden(field.NewPath("status", "loadBalancer", "ingress"), "may only be used when spec.type is LoadBalancer"),
						})
					}
					return c.SubResource(subresource).Update(ctx, obj, opts...)
				},
			})
			for _, advertising := range []bool{false, true, false} {
				prefs := tailscaled.Prefs{}
				prefs.Config.NodeID = "status-test"
				prefs.Config.UserProfile.LoginName = "proxy.test.ts.net"
				if advertising {
					prefs.AdvertiseServices = []string{"svc:default-status-test"}
				}
				profile, err := json.Marshal(prefs)
				if err != nil {
					t.Fatal(err)
				}
				mustUpdate(t, fc, state.Namespace, state.Name, func(s *corev1.Secret) {
					s.Labels = pgSecretLabels("test-pg", kubetypes.LabelSecretTypeState)
					mak.Set(&s.Data, string(ipn.CurrentProfileStateKey), []byte("status-profile"))
					mak.Set(&s.Data, "status-profile", profile)
				})
				expectReconciled(t, r, svc.Namespace, svc.Name)
				got := new(corev1.Service)
				if err := fc.Get(t.Context(), client.ObjectKeyFromObject(svc), got); err != nil {
					t.Fatal(err)
				}
				wantStatus := metav1.ConditionFalse
				if advertising {
					wantStatus = metav1.ConditionTrue
				}
				cond := tsoperator.GetServiceCondition(got, tsapi.IngressSvcConfigured)
				if cond == nil || cond.Status != wantStatus {
					t.Fatalf("advertising=%v: configured condition = %v, want %s", advertising, cond, wantStatus)
				}
				if advertising && svcType == corev1.ServiceTypeLoadBalancer {
					if len(got.Status.LoadBalancer.Ingress) != 1 || got.Status.LoadBalancer.Ingress[0].IP != vipTestIP || got.Status.LoadBalancer.Ingress[0].Hostname == "" {
						t.Fatalf("advertising=%v: load-balancer ingress = %v, want hostname and IP %s", advertising, got.Status.LoadBalancer.Ingress, vipTestIP)
					}
				} else if len(got.Status.LoadBalancer.Ingress) != 0 {
					t.Fatalf("advertising=%v: unexpected load-balancer ingress: %v", advertising, got.Status.LoadBalancer.Ingress)
				}
			}
		})
	}
}
