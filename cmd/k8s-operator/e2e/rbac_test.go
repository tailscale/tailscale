// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package e2e

import (
	"fmt"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/tstest"
)

// TestProxySecretAccess checks that the ServiceAccounts of a Service proxy and
// a ProxyGroup can get their own state Secret, but cannot get the operator's
// OAuth Secret or each other's state Secret, and cannot list Secrets.
//
// See [TestMain] for test requirements.
func TestProxySecretAccess(t *testing.T) {
	if tsClient == nil {
		t.Skip("TestProxySecretAccess requires a working tailnet client")
	}
	t.Parallel()

	svc := &corev1.Service{
		ObjectMeta: objectMeta(ns, generateName("secret-access")),
		Spec: corev1.ServiceSpec{
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: new("tailscale"),
			Ports:             []corev1.ServicePort{{Name: "http", Protocol: "TCP", Port: 80}},
		},
	}
	createAndCleanup(t, kubeClient, svc)
	pg := &tsapi.ProxyGroup{
		ObjectMeta: metav1.ObjectMeta{Name: generateName("secret-access")},
		Spec: tsapi.ProxyGroupSpec{
			Type:     tsapi.ProxyGroupTypeEgress,
			Replicas: new(int32(1)),
		},
	}
	createAndCleanup(t, kubeClient, pg)

	svcSTS := waitForProxyStatefulSet(t, "svc", svc.Name)
	pgSTS := waitForProxyStatefulSet(t, "proxygroup", pg.Name)

	for _, tc := range []struct {
		name  string
		sts   *appsv1.StatefulSet
		other string
	}{
		{name: "svc", sts: svcSTS, other: pgSTS.Name + "-0"},
		{name: "proxygroup", sts: pgSTS, other: svcSTS.Name + "-0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := fmt.Sprintf("system:serviceaccount:tailscale:%s", tc.sts.Spec.Template.Spec.ServiceAccountName)
			for _, check := range []struct {
				verb, name string
				want       bool
			}{
				{verb: "get", name: tc.sts.Name + "-0", want: true},
				{verb: "get", name: "operator-oauth", want: false},
				{verb: "get", name: tc.other, want: false},
				{verb: "list", want: false},
			} {
				sar := &authorizationv1.SubjectAccessReview{
					Spec: authorizationv1.SubjectAccessReviewSpec{
						User: user,
						ResourceAttributes: &authorizationv1.ResourceAttributes{
							Namespace: "tailscale",
							Verb:      check.verb,
							Resource:  "secrets",
							Name:      check.name,
						},
					},
				}
				if err := kubeClient.Create(t.Context(), sar); err != nil {
					t.Fatalf("failed to create SubjectAccessReview: %v", err)
				}
				if sar.Status.Allowed != check.want {
					t.Errorf("%s %s Secret %q: allowed = %t, want %t", user, check.verb, check.name, sar.Status.Allowed, check.want)
				}
			}
		})
	}
}

// waitForProxyStatefulSet waits for the operator to create the StatefulSet of
// the parent resource, and returns it.
func waitForProxyStatefulSet(t *testing.T, parentType, parentName string) *appsv1.StatefulSet {
	t.Helper()

	var sts *appsv1.StatefulSet
	if err := tstest.WaitFor(2*time.Minute, func() error {
		var list appsv1.StatefulSetList
		if err := kubeClient.List(t.Context(), &list, client.InNamespace("tailscale"), client.MatchingLabels{
			"tailscale.com/parent-resource-type": parentType,
			"tailscale.com/parent-resource":      parentName,
		}); err != nil {
			return err
		}
		if len(list.Items) != 1 {
			return fmt.Errorf("found %d StatefulSets for %s %s, want 1", len(list.Items), parentType, parentName)
		}
		sts = &list.Items[0]
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	return sts
}
