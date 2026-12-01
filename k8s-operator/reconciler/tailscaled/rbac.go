// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package tailscaled

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"tailscale.com/k8s-operator/reconciler"
)

// proxiesServiceAccountName is the ServiceAccount installed alongside the operator whose imagePullSecrets are
// copied onto each per-proxy ServiceAccount.
const proxiesServiceAccountName = "proxies"

// RBACOptions describes the ServiceAccount, Role and RoleBinding for one tailscaled StatefulSet. All three objects
// share Name.
type RBACOptions struct {
	Name      string
	Namespace string
	Labels    map[string]string

	// SecretNames are the only Secrets the pods may read and write: the per-pod state Secrets, which the operator
	// creates ahead of time.
	SecretNames []string
}

// EnsureRBAC creates or updates the ServiceAccount, Role and RoleBinding for opts. The ServiceAccount gets the
// imagePullSecrets of the proxies ServiceAccount, where the Helm chart sets its imagePullSecrets value.
func EnsureRBAC(ctx context.Context, cl client.Client, opts RBACOptions) error {
	pullSecrets, err := ProxiesImagePullSecrets(ctx, cl, opts.Namespace)
	if err != nil {
		return err
	}

	sa := newServiceAccount(opts, pullSecrets)
	if _, err = reconciler.CreateOrUpdate(ctx, cl, opts.Namespace, sa, func(s *corev1.ServiceAccount) {
		s.Labels = sa.Labels
		s.ImagePullSecrets = sa.ImagePullSecrets
	}); err != nil {
		return fmt.Errorf("failed to create or update ServiceAccount %q: %w", sa.Name, err)
	}

	role := newRole(opts)
	if _, err = reconciler.CreateOrUpdate(ctx, cl, opts.Namespace, role, func(r *rbacv1.Role) {
		r.Labels = role.Labels
		r.Rules = role.Rules
	}); err != nil {
		return fmt.Errorf("failed to create or update Role %q: %w", role.Name, err)
	}

	rb := newRoleBinding(opts)
	if _, err = reconciler.CreateOrUpdate(ctx, cl, opts.Namespace, rb, func(r *rbacv1.RoleBinding) {
		r.Labels = rb.Labels
		r.Subjects = rb.Subjects
	}); err != nil {
		return fmt.Errorf("failed to create or update RoleBinding %q: %w", rb.Name, err)
	}

	return nil
}

// SecretRules returns a rule that grants verbs on the named Secrets only. It returns no rules when names is empty,
// e.g. at zero replicas, because a rule with no resourceNames matches every Secret.
func SecretRules(names []string, verbs ...string) []rbacv1.PolicyRule {
	if len(names) == 0 {
		return nil
	}

	return []rbacv1.PolicyRule{{
		APIGroups:     []string{""},
		Resources:     []string{"secrets"},
		Verbs:         verbs,
		ResourceNames: names,
	}}
}

func newServiceAccount(opts RBACOptions, pullSecrets []corev1.LocalObjectReference) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      opts.Name,
			Namespace: opts.Namespace,
			Labels:    opts.Labels,
		},
		ImagePullSecrets: pullSecrets,
	}
}

// newRole returns a Role that grants access to opts.SecretNames and to the events containerboot emits.
func newRole(opts RBACOptions) *rbacv1.Role {
	rules := SecretRules(opts.SecretNames, "get", "patch", "update")
	rules = append(rules, rbacv1.PolicyRule{
		APIGroups: []string{""},
		Resources: []string{"events"},
		Verbs:     []string{"create", "patch", "get"},
	})

	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      opts.Name,
			Namespace: opts.Namespace,
			Labels:    opts.Labels,
		},
		Rules: rules,
	}
}

func newRoleBinding(opts RBACOptions) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      opts.Name,
			Namespace: opts.Namespace,
			Labels:    opts.Labels,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      "ServiceAccount",
			Name:      opts.Name,
			Namespace: opts.Namespace,
		}},
		RoleRef: rbacv1.RoleRef{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Role",
			Name:     opts.Name,
		},
	}
}

// ProxiesImagePullSecrets returns the imagePullSecrets of the proxies ServiceAccount in namespace, or nil if it does
// not exist.
func ProxiesImagePullSecrets(ctx context.Context, cl client.Client, namespace string) ([]corev1.LocalObjectReference, error) {
	var sa corev1.ServiceAccount
	err := cl.Get(ctx, types.NamespacedName{Namespace: namespace, Name: proxiesServiceAccountName}, &sa)
	switch {
	case apierrors.IsNotFound(err):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("failed to get ServiceAccount %q: %w", proxiesServiceAccountName, err)
	}

	return sa.ImagePullSecrets, nil
}
