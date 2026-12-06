# WinRM over HTTPS

HCMS talks to a domain controller on TCP 5986 only. The listener certificate comes from Active Directory Certificate Services. The driver refuses HTTP (port 5985 or `use_ssl: false`), basic authentication, and `tls_verify: false`. A live connection also needs `ca_file` or `ca_ref` in the secret or the device metadata so the enterprise CA is the trust anchor.

## Issue the listener certificate

On the domain controller, from an account that can enroll the template:

```powershell
.\scripts\Issue-WinRMCert.ps1 -CaConfig 'dc01\Lab-CA' -Template WinRM-HTTPS
```

Replace the CA config with the real one. The script submits a machine request, accepts the certificate, creates the HTTPS listener, and turns basic auth off. It does not open HTTP and it does not call `ntdsutil`.

Record `not_after` from the JSON it prints into the device metadata:

```yaml
metadata:
  use_ssl: true
  ca_ref: file:ad-cs-ca
  expiries:
    - name: winrm-listener
      kind: cert
      not_after: "2027-01-15T00:00:00+00:00"
```

The secret ref for the WinRM account stays `env:HCMS_SECRET_AD_DC01` (or `file:`). The password is not written next to the expiry date.

## What HCMS will not do

* Connect to `http://` or port 5985.
* Use `transport: basic`.
* Skip certificate validation.
* Export the CA private key. The CA key is not part of a GPO backup either.

## Notes from the first live enrolment (2026-12-05, hcms ADR 0015)

* The listener does not need a certificate from a dedicated WinRM template. An existing server-authentication certificate from the enterprise CA whose subject and SAN are the DC's DNS name works (for example the DC's DomainController certificate). Bind it with `New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbprint <thumbprint>` and open inbound TCP 5986.
* Put the DC's DNS name, not its IP, in the inventory `address`. The certificate check includes the host name.
* The backup account is domain-wide. Every DC secret must point at the same password; a second generated password breaks the second DC.
* `-SkipAccount` does not use the password, so the password file does not have to be copied to the second DC.
* If authentication works on one DC but is refused on another, check that Remote Management Users is in the WinRM RootSDDL on that DC.
* Record the listener certificate's `not_after` under `expiries` so the expiry push covers it.

