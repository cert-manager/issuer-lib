/*
Copyright 2026 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controllers

import (
	"context"
	"errors"
	"testing"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	cmgen "github.com/cert-manager/cert-manager/test/unit/gen"
	"github.com/go-logr/logr/testr"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/cert-manager/issuer-lib/api/v1alpha1"
	"github.com/cert-manager/issuer-lib/internal/kubeutil"
	"github.com/cert-manager/issuer-lib/internal/testapi/api"
	"github.com/cert-manager/issuer-lib/internal/testapi/testutil"
)

// A request for an ignored issuer must not be written to, not even to set the
// initial Ready condition.
func TestRequestForIgnoredIssuerIsNotPatched(t *testing.T) {
	t.Parallel()

	issuer := testutil.TestIssuer("issuer-1", testutil.SetTestIssuerNamespace("ns1"))
	cr := cmgen.CertificateRequest(
		"cr1",
		cmgen.SetCertificateRequestNamespace("ns1"),
		cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
			Group: api.SchemeGroupVersion.Group,
			Kind:  "TestIssuer",
			Name:  "issuer-1",
		}),
		cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
			Type:   cmapi.CertificateRequestConditionApproved,
			Status: cmmeta.ConditionTrue,
		}),
	)

	scheme := runtime.NewScheme()
	require.NoError(t, setupCertificateRequestReconcilerScheme(scheme))
	require.NoError(t, api.AddToScheme(scheme))
	recorder := events.NewFakeRecorder(10)

	controller := (&CertificateRequestReconciler{
		RequestController: RequestController{
			IssuerTypes:      []v1alpha1.Issuer{&api.TestIssuer{}},
			FieldOwner:       "test",
			MaxRetryDuration: time.Minute,
			EventSource:      kubeutil.NewEventStore(),
			Client:           fake.NewClientBuilder().WithScheme(scheme).WithObjects(issuer, cr).Build(),
			EventRecorder:    recorder,
			Clock:            clocktesting.NewFakeClock(randomTime()),
			IgnoreIssuer: func(context.Context, v1alpha1.Issuer) (bool, error) {
				return true, nil
			},
		},
	}).Init()
	require.NoError(t, controller.setAllIssuerTypesWithGroupVersionKind(scheme))

	_, statusPatch, err := controller.reconcileStatusPatch(testr.New(t), t.Context(), reconcile.Request{
		NamespacedName: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
	})
	require.NoError(t, err)
	require.Nil(t, statusPatch)
	require.Empty(t, recorder.Events)
}

// A failed issuer Get cannot tell whether the issuer is ignored, so the request
// must not be written to either.
func TestRequestIsNotPatchedWhenIssuerGetFails(t *testing.T) {
	t.Parallel()

	issuer := testutil.TestIssuer("issuer-1", testutil.SetTestIssuerNamespace("ns1"))
	cr := cmgen.CertificateRequest(
		"cr1",
		cmgen.SetCertificateRequestNamespace("ns1"),
		cmgen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
			Group: api.SchemeGroupVersion.Group,
			Kind:  "TestIssuer",
			Name:  "issuer-1",
		}),
		cmgen.SetCertificateRequestStatusCondition(cmapi.CertificateRequestCondition{
			Type:   cmapi.CertificateRequestConditionApproved,
			Status: cmmeta.ConditionTrue,
		}),
	)

	scheme := runtime.NewScheme()
	require.NoError(t, setupCertificateRequestReconcilerScheme(scheme))
	require.NoError(t, api.AddToScheme(scheme))
	recorder := events.NewFakeRecorder(10)

	controller := (&CertificateRequestReconciler{
		RequestController: RequestController{
			IssuerTypes:      []v1alpha1.Issuer{&api.TestIssuer{}},
			FieldOwner:       "test",
			MaxRetryDuration: time.Minute,
			EventSource:      kubeutil.NewEventStore(),
			Client:           fake.NewClientBuilder().WithScheme(scheme).WithObjects(issuer, cr).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, isIssuer := obj.(*api.TestIssuer); isIssuer {
						return errors.New("get failed")
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).Build(),
			EventRecorder:    recorder,
			Clock:            clocktesting.NewFakeClock(randomTime()),
			IgnoreIssuer: func(context.Context, v1alpha1.Issuer) (bool, error) {
				return true, nil
			},
		},
	}).Init()
	require.NoError(t, controller.setAllIssuerTypesWithGroupVersionKind(scheme))

	_, statusPatch, err := controller.reconcileStatusPatch(testr.New(t), t.Context(), reconcile.Request{
		NamespacedName: types.NamespacedName{Namespace: "ns1", Name: "cr1"},
	})
	require.ErrorContains(t, err, "get failed")
	require.Nil(t, statusPatch)
	require.Empty(t, recorder.Events)
}
