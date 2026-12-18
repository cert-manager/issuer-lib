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

package signer

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"testing"

	apiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	digitalSignature = x509.KeyUsageDigitalSignature
	keyEncipherment  = x509.KeyUsageKeyEncipherment
)

type testKeys struct {
	rsa, ecdsa, ed25519, mldsa crypto.Signer
}

func generateTestKeys(t *testing.T) testKeys {
	t.Helper()

	rsaKey, err := pki.GenerateRSAPrivateKey(2048)
	require.NoError(t, err)
	ecdsaKey, err := pki.GenerateECPrivateKey(384)
	require.NoError(t, err)
	ed25519Key, err := pki.GenerateEd25519PrivateKey()
	require.NoError(t, err)
	mldsaKey, err := pki.GenerateMLDSAPrivateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	return testKeys{rsa: rsaKey, ecdsa: ecdsaKey, ed25519: ed25519Key, mldsa: mldsaKey}
}

// testCSR returns a PEM CSR for the key. If keyUsage is not nil, the CSR has a
// key usage extension which encodes it.
func testCSR(t *testing.T, key crypto.Signer, keyUsage *x509.KeyUsage) []byte {
	t.Helper()

	template := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "example.com"},
	}
	if keyUsage != nil {
		ext, err := pki.MarshalKeyUsage(*keyUsage)
		require.NoError(t, err)
		template.ExtraExtensions = []pkix.Extension{ext}
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func certificateDetails(csrPEM []byte, isCA bool, usages ...cmapi.KeyUsage) (CertificateDetails, error) {
	return CertificateRequestObjectFromCertificateRequest(&cmapi.CertificateRequest{
		Spec: cmapi.CertificateRequestSpec{
			Request: csrPEM,
			IsCA:    isCA,
			Usages:  usages,
		},
	}).GetCertificateDetails()
}

// TestCertificateRequestDefaultKeyUsages checks which key usages encoded in a
// CSR are accepted when the CertificateRequest requests no usages, and that the
// certificate template keeps the encoded usages. The cases match
// TestCertificateTemplateFromCertificateRequestDefaultKeyUsages in
// cert-manager's pkg/util/pki.
func TestCertificateRequestDefaultKeyUsages(t *testing.T) {
	keys := generateTestKeys(t)

	tests := map[string]struct {
		key      crypto.Signer
		accepted []x509.KeyUsage
		rejected []x509.KeyUsage
	}{
		"RSA": {
			key:      keys.rsa,
			accepted: []x509.KeyUsage{digitalSignature | keyEncipherment},
			rejected: []x509.KeyUsage{digitalSignature, keyEncipherment},
		},
		"ECDSA": {
			key:      keys.ecdsa,
			accepted: []x509.KeyUsage{digitalSignature, digitalSignature | keyEncipherment},
			rejected: []x509.KeyUsage{keyEncipherment},
		},
		"Ed25519": {
			key:      keys.ed25519,
			accepted: []x509.KeyUsage{digitalSignature, digitalSignature | keyEncipherment},
			rejected: []x509.KeyUsage{keyEncipherment},
		},
		"ML-DSA": {
			key:      keys.mldsa,
			accepted: []x509.KeyUsage{digitalSignature},
			rejected: []x509.KeyUsage{digitalSignature | keyEncipherment, keyEncipherment},
		},
	}

	for name, test := range tests {
		for _, isCA := range []bool{false, true} {
			template := func(t *testing.T, encoded x509.KeyUsage) (*x509.Certificate, error) {
				t.Helper()

				if isCA {
					encoded |= x509.KeyUsageCertSign
				}
				details, err := certificateDetails(testCSR(t, test.key, &encoded), isCA)
				require.NoError(t, err)

				return details.CertificateTemplate()
			}

			for _, encoded := range test.accepted {
				t.Run(fmt.Sprintf("%s isCA=%t accepts %v", name, isCA, apiutil.KeyUsageStrings(encoded)), func(t *testing.T) {
					got, err := template(t, encoded)
					require.NoError(t, err)

					want := encoded
					if isCA {
						want |= x509.KeyUsageCertSign
					}
					assert.Equal(t, want, got.KeyUsage)
				})
			}

			for _, encoded := range test.rejected {
				t.Run(fmt.Sprintf("%s isCA=%t rejects %v", name, isCA, apiutil.KeyUsageStrings(encoded)), func(t *testing.T) {
					_, err := template(t, encoded)
					require.ErrorContains(t, err, "encoded CSR error: the KeyUsages")
				})
			}
		}
	}
}

// TestCertificateRequestDefaultKeyUsagesWithoutExtension checks the default
// key usages for a CSR which has no key usage extension. The certificate
// template has the default usages.
func TestCertificateRequestDefaultKeyUsagesWithoutExtension(t *testing.T) {
	keys := generateTestKeys(t)

	tests := map[string]struct {
		key  crypto.Signer
		want x509.KeyUsage
	}{
		"RSA":     {key: keys.rsa, want: digitalSignature | keyEncipherment},
		"ECDSA":   {key: keys.ecdsa, want: digitalSignature},
		"Ed25519": {key: keys.ed25519, want: digitalSignature},
		"ML-DSA":  {key: keys.mldsa, want: digitalSignature},
	}

	for name, test := range tests {
		for _, isCA := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s isCA=%t", name, isCA), func(t *testing.T) {
				want := test.want
				if isCA {
					want |= x509.KeyUsageCertSign
				}

				details, err := certificateDetails(testCSR(t, test.key, nil), isCA)
				require.NoError(t, err)
				assert.Equal(t, want, details.KeyUsage)
				assert.Empty(t, details.ExtKeyUsage)

				got, err := details.CertificateTemplate()
				require.NoError(t, err)
				assert.Equal(t, want, got.KeyUsage)
			})
		}
	}
}

// TestCertificateRequestExplicitKeyUsages checks that usages requested by the
// CertificateRequest are used as they are, whatever the key.
func TestCertificateRequestExplicitKeyUsages(t *testing.T) {
	keys := generateTestKeys(t)

	tests := map[string]struct {
		key           crypto.Signer
		usages        []cmapi.KeyUsage
		wantUsage     x509.KeyUsage
		wantExtUsages []x509.ExtKeyUsage
	}{
		"ECDSA with digital signature and key encipherment": {
			key:       keys.ecdsa,
			usages:    []cmapi.KeyUsage{cmapi.UsageDigitalSignature, cmapi.UsageKeyEncipherment},
			wantUsage: digitalSignature | keyEncipherment,
		},
		"Ed25519 with digital signature and server auth": {
			key:           keys.ed25519,
			usages:        []cmapi.KeyUsage{cmapi.UsageDigitalSignature, cmapi.UsageServerAuth},
			wantUsage:     digitalSignature,
			wantExtUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		},
		"RSA with digital signature": {
			key:       keys.rsa,
			usages:    []cmapi.KeyUsage{cmapi.UsageDigitalSignature},
			wantUsage: digitalSignature,
		},
		"ML-DSA with digital signature and client auth": {
			key:           keys.mldsa,
			usages:        []cmapi.KeyUsage{cmapi.UsageDigitalSignature, cmapi.UsageClientAuth},
			wantUsage:     digitalSignature,
			wantExtUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			details, err := certificateDetails(testCSR(t, test.key, nil), false, test.usages...)
			require.NoError(t, err)
			assert.Equal(t, test.wantUsage, details.KeyUsage)
			assert.Equal(t, test.wantExtUsages, details.ExtKeyUsage)
		})
	}
}

// TestCertificateRequestKeyUsagesInvalidCSR checks that the CSR is only
// decoded when the CertificateRequest requests no usages.
func TestCertificateRequestKeyUsagesInvalidCSR(t *testing.T) {
	invalidCSR := []byte("not a CSR")

	t.Run("no usages", func(t *testing.T) {
		_, err := certificateDetails(invalidCSR, false)
		require.ErrorContains(t, err, "failed to decode the CSR to choose the default key usages")
	})

	t.Run("explicit usages", func(t *testing.T) {
		details, err := certificateDetails(invalidCSR, false, cmapi.UsageDigitalSignature)
		require.NoError(t, err)
		assert.Equal(t, digitalSignature, details.KeyUsage)
	})
}
