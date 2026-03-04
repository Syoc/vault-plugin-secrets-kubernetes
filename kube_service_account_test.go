// Copyright IBM Corp. 2022, 2025
// SPDX-License-Identifier: MPL-2.0

package kubesecrets

import (
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8s_errors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8s_testing "k8s.io/client-go/testing"
)

// revokeRequest builds a logical.Request with InternalData matching what createCreds stores.
func revokeRequest(namespace, serviceAccount, roleBinding, role, roleType string, isClusterRoleBinding bool) *logical.Request {
	return &logical.Request{
		Storage: new(logical.InmemStorage),
		Secret: &logical.Secret{
			InternalData: map[string]interface{}{
				"service_account_namespace": namespace,
				"cluster_role_binding":      isClusterRoleBinding,
				"created_service_account":   serviceAccount,
				"created_role_binding":      roleBinding,
				"created_role":              role,
				"created_role_type":         roleType,
			},
		},
	}
}

// TestKubeTokenRevoke_NoClient verifies that kubeTokenRevoke returns nil (no error)
// when the Kubernetes client cannot be built (e.g. no config stored), so that the
// secret engine can always be disabled even when the cluster is unreachable.
func TestKubeTokenRevoke_NoClient(t *testing.T) {
	b, _ := getTestBackend(t)
	// No config stored and no cached client → getClient will fail.

	req := revokeRequest("default", "my-sa", "my-rb", "my-role", "Role", false)
	resp, err := b.kubeTokenRevoke(context.Background(), req, nil)
	assert.NoError(t, err)
	assert.Nil(t, resp)
}

// TestKubeTokenRevoke_K8sDeleteError verifies that kubeTokenRevoke returns nil even
// when Kubernetes API calls fail (e.g. auth errors, cluster unreachable), so that
// Vault can always complete lease revocation and engine disable.
func TestKubeTokenRevoke_K8sDeleteError(t *testing.T) {
	b, _ := getTestBackend(t)

	// Inject a fake K8s client whose delete calls all return errors.
	fakeClient := fake.NewSimpleClientset()
	deleteErr := errors.New("connection refused")
	fakeClient.PrependReactor("delete", "*", func(action k8s_testing.Action) (bool, runtime.Object, error) {
		return true, nil, deleteErr
	})
	b.client = &client{k8s: fakeClient}

	req := revokeRequest("default", "my-sa", "my-rb", "my-role", "Role", false)
	resp, err := b.kubeTokenRevoke(context.Background(), req, nil)
	assert.NoError(t, err)
	assert.Nil(t, resp)
}

// TestKubeTokenRevoke_K8sAuthError verifies that auth errors (e.g. 403 Forbidden)
// from a live cluster also do not block revocation.
func TestKubeTokenRevoke_K8sAuthError(t *testing.T) {
	b, _ := getTestBackend(t)

	fakeClient := fake.NewSimpleClientset()
	forbiddenErr := k8s_errors.NewForbidden(schema.GroupResource{Resource: "serviceaccounts"}, "my-sa", errors.New("forbidden"))
	fakeClient.PrependReactor("delete", "*", func(action k8s_testing.Action) (bool, runtime.Object, error) {
		return true, nil, forbiddenErr
	})
	b.client = &client{k8s: fakeClient}

	req := revokeRequest("default", "my-sa", "my-rb", "my-role", "Role", false)
	resp, err := b.kubeTokenRevoke(context.Background(), req, nil)
	assert.NoError(t, err)
	assert.Nil(t, resp)
}

// TestKubeTokenRevoke_Success verifies that kubeTokenRevoke succeeds normally
// when all Kubernetes deletes succeed.
func TestKubeTokenRevoke_Success(t *testing.T) {
	b, _ := getTestBackend(t)

	fakeClient := fake.NewSimpleClientset()
	b.client = &client{k8s: fakeClient}

	req := revokeRequest("default", "my-sa", "my-rb", "my-role", "Role", false)
	resp, err := b.kubeTokenRevoke(context.Background(), req, nil)
	require.NoError(t, err)
	assert.Nil(t, resp)
}

// TestKubeTokenRevoke_AlreadyDeleted verifies that NotFound errors (resources
// already gone) are silently ignored and revocation succeeds.
func TestKubeTokenRevoke_AlreadyDeleted(t *testing.T) {
	b, _ := getTestBackend(t)

	fakeClient := fake.NewSimpleClientset()
	notFoundErr := k8s_errors.NewNotFound(schema.GroupResource{Resource: "serviceaccounts"}, "my-sa")
	fakeClient.PrependReactor("delete", "*", func(action k8s_testing.Action) (bool, runtime.Object, error) {
		return true, nil, notFoundErr
	})
	b.client = &client{k8s: fakeClient}

	req := revokeRequest("default", "my-sa", "my-rb", "my-role", "Role", false)
	resp, err := b.kubeTokenRevoke(context.Background(), req, nil)
	assert.NoError(t, err)
	assert.Nil(t, resp)
}

// TestKubeTokenRevoke_EmptyResources verifies that revocation is a no-op (and
// succeeds) when no Kubernetes resources were created for the credential.
func TestKubeTokenRevoke_EmptyResources(t *testing.T) {
	b, _ := getTestBackend(t)
	b.client = &client{k8s: fake.NewSimpleClientset()}

	req := revokeRequest("default", "", "", "", "", false)
	resp, err := b.kubeTokenRevoke(context.Background(), req, nil)
	assert.NoError(t, err)
	assert.Nil(t, resp)
}
