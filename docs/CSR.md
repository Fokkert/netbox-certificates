# Certificate signing requests

A CSR contains a public key and the identity and extensions you want an issuer to consider. Generate the request in NetBox or [import an existing request](IMPORTS.md). The issuer may change or omit requested extensions.

## Templates

Under **Inventory → Certificate Templates**, create a template for a repeatable request, such as an internal web service. Set the preferred authority and the subject, key or extension defaults that are common to that request type. Leave host-specific names for the operator to review. Select the template before completing **Generate CSR** and check the populated values.

A generated request retains its template and preferred authority. Editing a template affects future requests. It cannot change a signed request or issue a certificate.

## Generate a request

1. Open **General → Generate CSR**. Select an optional template. Enter a recognizable inventory name, owner and groups. If you leave the inventory name empty, the common name is used.
2. Enter the common name and the subject fields required by your issuer. The common name is limited to 64 UTF-8 bytes. Use a two-letter country code when supplying a country.
3. Enter subject alternative names. Supported types are DNS, IP, EMAIL and URI. In text input use one entry per line.
4. Select an existing private key or leave that choice blank to generate one. For a new key choose RSA, ECDSA, Ed25519 or Ed448. Use the size or curve and signature options appropriate to the algorithm and issuer.
5. Review key usage and extended key usage. For a typical HTTPS endpoint, confirm that the requested names cover the service and that TLS Web Server Authentication is selected. Request CA capability only for an intended CA request. A path length requires a CA request.
6. Submit the form and inspect the saved request. Open **X.509 Extensions** and compare the SANs and usages with your intended values.

Example SAN input for an endpoint with two names and one address

```text
DNS:portal.example.org
DNS:portal-alt.example.org
IP:192.0.2.40
```

## Permissions and grouping

Creating a request requires CSR Add. Generating a new key also requires Private Key Add. An existing key requires View and **use**. The download action is separate. You also need access to matching records and permission to create a bundle or change a matching bundle.

A CSR group applies to the request. A private key group applies to a newly generated key. A bundle group applies to the matching bundle. Selecting an existing key leaves its group assignments intact.

## After generation

Download the CSR with the applicable permission and send the public request to the issuer through your normal process. Keep the private key under your organization’s controls.

Import the signed certificate and the appropriate issuer certificates. Open the CSR and check the linked certificate, public key fingerprint and bundle. Compare the certificate’s actual extensions with the requested values before assigning it to a [service](SERVICES.md).

If no certificate matches, compare public key fingerprints on the request and certificate. A similar name alone does not establish a match. Check that you have View access to both objects. If the issued names or usages differ from what the service needs, review the request with the issuer.
