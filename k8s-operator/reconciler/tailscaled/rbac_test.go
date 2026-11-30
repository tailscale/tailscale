// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package tailscaled_test

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"tailscale.com/k8s-operator/reconciler/reconcilertest"
	"tailscale.com/k8s-operator/reconciler/tailscaled"
)

func TestEnsureRBAC(t *testing.T) {
	labels := map[string]string{"app": "test"}
	meta := metav1.ObjectMeta{
		Name:      "ts-test-abcde",
		Namespace: "operator-ns",
		Labels:    labels,
	}
	secretsRule := func(names ...string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			Verbs:         []string{"get", "patch", "update"},
			ResourceNames: names,
		}
	}
	eventsRule := rbacv1.PolicyRule{
		APIGroups: []string{""},
		Resources: []string{"events"},
		Verbs:     []string{"create", "patch", "get"},
	}

	tests := []struct {
		name            string
		existing        []client.Object
		secretNames     []string
		interceptors    interceptor.Funcs
		wantErr         bool
		wantRules       []rbacv1.PolicyRule
		wantPullSecrets []corev1.LocalObjectReference
	}{
		{
			name:        "single_replica",
			secretNames: []string{"ts-test-abcde-0"},
			wantRules:   []rbacv1.PolicyRule{secretsRule("ts-test-abcde-0"), eventsRule},
		},
		{
			name:        "multiple_replicas",
			secretNames: []string{"ts-test-abcde-0", "ts-test-abcde-1", "ts-test-abcde-2"},
			wantRules:   []rbacv1.PolicyRule{secretsRule("ts-test-abcde-0", "ts-test-abcde-1", "ts-test-abcde-2"), eventsRule},
		},
		{
			name:      "no_replicas_grants_no_secrets",
			wantRules: []rbacv1.PolicyRule{eventsRule},
		},
		{
			name: "narrows_existing_role_on_scale_down",
			existing: []client.Object{&rbacv1.Role{
				ObjectMeta: meta,
				Rules:      []rbacv1.PolicyRule{secretsRule("ts-test-abcde-0", "ts-test-abcde-1"), eventsRule},
			}},
			secretNames: []string{"ts-test-abcde-0"},
			wantRules:   []rbacv1.PolicyRule{secretsRule("ts-test-abcde-0"), eventsRule},
		},
		{
			name: "copies_image_pull_secrets_from_proxies_service_account",
			existing: []client.Object{&corev1.ServiceAccount{
				ObjectMeta:       metav1.ObjectMeta{Name: "proxies", Namespace: "operator-ns"},
				ImagePullSecrets: []corev1.LocalObjectReference{{Name: "regcred"}},
			}},
			secretNames:     []string{"ts-test-abcde-0"},
			wantRules:       []rbacv1.PolicyRule{secretsRule("ts-test-abcde-0"), eventsRule},
			wantPullSecrets: []corev1.LocalObjectReference{{Name: "regcred"}},
		},
		{
			name: "fails_when_proxies_service_account_get_fails",
			interceptors: interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if key.Name == "proxies" {
						return errors.New("internal error")
					}
					return c.Get(ctx, key, obj, opts...)
				},
			},
			secretNames: []string{"ts-test-abcde-0"},
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fc := reconcilertest.NewClientBuilder().
				WithObjects(tt.existing...).
				WithInterceptorFuncs(tt.interceptors).
				Build()

			err := tailscaled.EnsureRBAC(t.Context(), fc, tailscaled.RBACOptions{
				Name:        "ts-test-abcde",
				Namespace:   "operator-ns",
				Labels:      labels,
				SecretNames: tt.secretNames,
			})
			if tt.wantErr {
				if err == nil {
					t.Fatal("EnsureRBAC() succeeded, want error")
				}
				reconcilertest.ExpectMissing[corev1.ServiceAccount](t, fc, "operator-ns", "ts-test-abcde")
				return
			}
			if err != nil {
				t.Fatalf("EnsureRBAC() error = %v", err)
			}

			reconcilertest.ExpectEqual(t, fc, &corev1.ServiceAccount{
				ObjectMeta:       meta,
				ImagePullSecrets: tt.wantPullSecrets,
			})
			reconcilertest.ExpectEqual(t, fc, &rbacv1.Role{
				ObjectMeta: meta,
				Rules:      tt.wantRules,
			})
			reconcilertest.ExpectEqual(t, fc, &rbacv1.RoleBinding{
				ObjectMeta: meta,
				Subjects: []rbacv1.Subject{{
					Kind:      "ServiceAccount",
					Name:      "ts-test-abcde",
					Namespace: "operator-ns",
				}},
				RoleRef: rbacv1.RoleRef{
					APIGroup: "rbac.authorization.k8s.io",
					Kind:     "Role",
					Name:     "ts-test-abcde",
				},
			})
		})
	}
}
