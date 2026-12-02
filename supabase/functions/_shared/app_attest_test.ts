// Run with tool/test_deno.sh.
//
// Fixtures: real App Attest data recorded by node-app-attest (David Übelacker,
// MIT License), https://github.com/uebelack/node-app-attest at commit
// 493d029e2d6a7e6bc8b4e4d032b01fb204b85c39: test/fixtures/attestation-*.json
// and the assertion in test/verifyAssertion.test.js.
import { assertEquals, assertThrows } from "jsr:@std/assert@1.0.19";
import { decodeCbor, encodeCbor } from "jsr:@std/cbor@0.1.10";
import {
  AppAttestError,
  type AppAttestFailure,
  verifyAssertion,
  verifyAttestation,
} from "./app_attest.ts";

const b64 = (s: string) =>
  Uint8Array.from(atob(s.replace(/\s/g, "")), (c) => c.charCodeAt(0));
const utf8 = (s: string) => new TextEncoder().encode(s);

const APP_ID = "V8H6LQ9448.io.uebelacker.AppAttestExample";
// Inside both credential certificates' validity (Feb-Dec 2024).
const NOW = new Date("2024-06-01T00:00:00Z");

const DEV = {
  keyId: b64("s/134MbeEEZDZKCvOTf+jZgNhpoDwdXZ8cKfTym8FUg="),
  challenge: b64("NmY0NmFhZWItMzk4OS00NWRiLThjMjQtNmNjODhhNzZlNzg5"),
  attestation: b64(`
o2NmbXRvYXBwbGUtYXBwYXR0ZXN0Z2F0dFN0bXSiY3g1Y4JZAzgwggM0MIICuqADAgECAgYBjXXN
niswCgYIKoZIzj0EAwIwTzEjMCEGA1UEAwwaQXBwbGUgQXBwIEF0dGVzdGF0aW9uIENBIDExEzAR
BgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwHhcNMjQwMjAzMjAyNzA2WhcN
MjUwMTA4MDYyMTA2WjCBkTFJMEcGA1UEAwxAYjNmZDc3ZTBjNmRlMTA0NjQzNjRhMGFmMzkzN2Zl
OGQ5ODBkODY5YTAzYzFkNWQ5ZjFjMjlmNGYyOWJjMTU0ODEaMBgGA1UECwwRQUFBIENlcnRpZmlj
YXRpb24xEzARBgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAATUbRMd9sTNTCHp+VvhPrOISWBBq6xvez0e2WTNoFHd1iPc7BA0QRR6
BudOs2wJsXdtLx8XG7CmOF1/RxA5tK/vo4IBPTCCATkwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8E
BAMCBPAwgYoGCSqGSIb3Y2QIBQR9MHukAwIBCr+JMAMCAQG/iTEDAgEAv4kyAwIBAb+JMwMCAQG/
iTQrBClWOEg2TFE5NDQ4LmlvLnVlYmVsYWNrZXIuQXBwQXR0ZXN0RXhhbXBsZaUGBARza3Mgv4k2
AwIBBb+JNwMCAQC/iTkDAgEAv4k6AwIBAL+JOwMCAQAwVwYJKoZIhvdjZAgHBEowSL+KeAgEBjE3
LjIuMb+IUAcCBQD/////v4p7BwQFMjFDNja/in0IBAYxNy4yLjG/in4DAgEAv4sMDwQNMjEuMy42
Ni4wLjAsMDAzBgkqhkiG92NkCAIEJjAkoSIEIM5NSa3vXruGr5szchuQ4E6N36Nm/mZlkJflZq9S
dm4ZMAoGCCqGSM49BAMCA2gAMGUCMHlYC0KJPqTmF+QSnMlf3MH2XPSrSRnjyNI5yaSGNqeIkHlL
JJQj3IUnMKA8JsCXsAIxAIo0HeGatVEyQhqrS9Ug9/3HbMXTGXqxRcdnT3XrA/atw4UYzwsK/vEE
bRItNrbsKFkCRzCCAkMwggHIoAMCAQICEAm6xeG8QBrZ1FOVvDgaCFQwCgYIKoZIzj0EAwMwUjEm
MCQGA1UEAwwdQXBwbGUgQXBwIEF0dGVzdGF0aW9uIFJvb3QgQ0ExEzARBgNVBAoMCkFwcGxlIElu
Yy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwHhcNMjAwMzE4MTgzOTU1WhcNMzAwMzEzMDAwMDAwWjBP
MSMwIQYDVQQDDBpBcHBsZSBBcHAgQXR0ZXN0YXRpb24gQ0EgMTETMBEGA1UECgwKQXBwbGUgSW5j
LjETMBEGA1UECAwKQ2FsaWZvcm5pYTB2MBAGByqGSM49AgEGBSuBBAAiA2IABK5bN6B3TXmyNY9A
59HyJibxwl/vF4At6rOCalmHT/jSrRUleJqiZgQZEki2PLlnBp6Y02O9XjcPv6COMp6Ac6mF53Ru
o1mi9m8p2zKvRV4hFljVZ6+eJn6yYU3CGmbOmaNmMGQwEgYDVR0TAQH/BAgwBgEB/wIBADAfBgNV
HSMEGDAWgBSskRBTM72+aEH/pwyp5frq5eWKoTAdBgNVHQ4EFgQUPuNdHAQZqcm0MfiEdNbh4Vdy
45swDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2kAMGYCMQC7voiNc40FAs+8/WZtCVdQNbzW
hyw/hDBJJint0fkU6HmZHJrota7406hUM/e2DQYCMQCrOO3QzIHtAKRSw7pE+ZNjZVP+zCl/LrTf
n16+WkrKtplcS4IN+QQ4b3gHu1iUObdncmVjZWlwdFkOrzCABgkqhkiG9w0BBwKggDCAAgEBMQ8w
DQYJYIZIAWUDBAIBBQAwgAYJKoZIhvcNAQcBoIAkgASCA+gxggRqMDECAQICAQEEKVY4SDZMUTk0
NDguaW8udWViZWxhY2tlci5BcHBBdHRlc3RFeGFtcGxlMIIDQgIBAwIBAQSCAzgwggM0MIICuqAD
AgECAgYBjXXNniswCgYIKoZIzj0EAwIwTzEjMCEGA1UEAwwaQXBwbGUgQXBwIEF0dGVzdGF0aW9u
IENBIDExEzARBgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwHhcNMjQwMjAz
MjAyNzA2WhcNMjUwMTA4MDYyMTA2WjCBkTFJMEcGA1UEAwxAYjNmZDc3ZTBjNmRlMTA0NjQzNjRh
MGFmMzkzN2ZlOGQ5ODBkODY5YTAzYzFkNWQ5ZjFjMjlmNGYyOWJjMTU0ODEaMBgGA1UECwwRQUFB
IENlcnRpZmljYXRpb24xEzARBgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATUbRMd9sTNTCHp+VvhPrOISWBBq6xvez0e2WTNoFHd
1iPc7BA0QRR6BudOs2wJsXdtLx8XG7CmOF1/RxA5tK/vo4IBPTCCATkwDAYDVR0TAQH/BAIwADAO
BgNVHQ8BAf8EBAMCBPAwgYoGCSqGSIb3Y2QIBQR9MHukAwIBCr+JMAMCAQG/iTEDAgEAv4kyAwIB
Ab+JMwMCAQG/iTQrBClWOEg2TFE5NDQ4LmlvLnVlYmVsYWNrZXIuQXBwQXR0ZXN0RXhhbXBsZaUG
BARza3Mgv4k2AwIBBb+JNwMCAQC/iTkDAgEAv4k6AwIBAL+JOwMCAQAwVwYJKoZIhvdjZAgHBEow
SL+KeAgEBjE3LjIuMb+IUAcCBQD/////v4p7BwQFMjFDNja/in0IBAYxNy4yLjG/in4DAgEAv4sM
DwQNMjEuMy42Ni4wLjAsMDAzBgkqhkiG92NkCAIEJjAkoSIEIM5NSa3vXruGr5szchuQ4E6N36Nm
/mZlkJflZq9Sdm4ZMAoGCCqGSM49BAMCA2gAMGUCMHlYC0KJPqTmF+QSnMlf3MH2XPSrSRnjyNI5
yaSGNqeIkHlLJJQj3IUnMKA8JsCXsAIxAIo0HeGatVEyQhqrS9Ug9/3HbMXTGXqxRcdnT3XrA/at
w4UYzwsK/vEEbRItNrbsKDAoAgEEAgEBBCCU3wfNkLCWvlrQ0iwz2h6NdnA1ymMXJeLGeG8gFJmU
ITBgAgEFAgEBBFgxZmt5Q2hVMUIwNWkwNW5Rem85MlErajZWbDR6U3duNytVb0h6bVd0ckJuN1ly
aDBNNTFveFF3BIGGbXpJV2tTUFhqK1RJOC9jNFRHOHdCTmhkV1ZJZ0VsUT09MA4CAQYCAQEEBkFU
VEVTVDAPAgEHAgEBBAdzYW5kYm94MCACAQwCAQEEGDIwMjQtMDItMDRUMjA6Mjc6MDYuMTkzWjAg
AgEVAgEBBBgyMDI0LTA1LTA0VDIwOjI3OjA2LjE5M1oAAAAAAACggDCCA60wggNUoAMCAQICEH3N
mVEtjH3NFgveDjiBekIwCgYIKoZIzj0EAwIwfDEwMC4GA1UEAwwnQXBwbGUgQXBwbGljYXRpb24g
SW50ZWdyYXRpb24gQ0EgNSAtIEcxMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhv
cml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMjMwMzA4MTUyOTE3WhcN
MjQwNDA2MTUyOTE2WjBaMTYwNAYDVQQDDC1BcHBsaWNhdGlvbiBBdHRlc3RhdGlvbiBGcmF1ZCBS
ZWNlaXB0IFNpZ25pbmcxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAE2pgoZ+9d0imsG72+nHEJ7T/XS6UZeRiwRGwaMi/mVldJ7Pmxu9UE
cwJs5pTYHdPICN2Cfh6zy/vx/Sop4n8Q/aOCAdgwggHUMAwGA1UdEwEB/wQCMAAwHwYDVR0jBBgw
FoAU2Rf+S2eQOEuS9NvO1VeAFAuPPckwQwYIKwYBBQUHAQEENzA1MDMGCCsGAQUFBzABhidodHRw
Oi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFhaWNhNWcxMDEwggEcBgNVHSAEggETMIIBDzCCAQsG
CSqGSIb3Y2QFATCB/TCBwwYIKwYBBQUHAgIwgbYMgbNSZWxpYW5jZSBvbiB0aGlzIGNlcnRpZmlj
YXRlIGJ5IGFueSBwYXJ0eSBhc3N1bWVzIGFjY2VwdGFuY2Ugb2YgdGhlIHRoZW4gYXBwbGljYWJs
ZSBzdGFuZGFyZCB0ZXJtcyBhbmQgY29uZGl0aW9ucyBvZiB1c2UsIGNlcnRpZmljYXRlIHBvbGlj
eSBhbmQgY2VydGlmaWNhdGlvbiBwcmFjdGljZSBzdGF0ZW1lbnRzLjA1BggrBgEFBQcCARYpaHR0
cDovL3d3dy5hcHBsZS5jb20vY2VydGlmaWNhdGVhdXRob3JpdHkwHQYDVR0OBBYEFEzxp58QYYoa
OWTMbebbOwdil3a9MA4GA1UdDwEB/wQEAwIHgDAPBgkqhkiG92NkDA8EAgUAMAoGCCqGSM49BAMC
A0cAMEQCIHrbZOJ1nE8FFv8sSdvzkCwvESymd45Qggp0g5ysO5vsAiBFNcdgKjJATfkqgWf8l7Zy
4AmZ1CmKlucFy+0JcBdQjTCCAvkwggJ/oAMCAQICEFb7g9Qr/43DN5kjtVqubr0wCgYIKoZIzj0E
AwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZp
Y2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTkw
MzIyMTc1MzMzWhcNMzQwMzIyMDAwMDAwWjB8MTAwLgYDVQQDDCdBcHBsZSBBcHBsaWNhdGlvbiBJ
bnRlZ3JhdGlvbiBDQSA1IC0gRzExJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9y
aXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzBZMBMGByqGSM49AgEGCCqGSM49
AwEHA0IABJLOY719hrGrKAo7HOGv+wSUgJGs9jHfpssoNW9ES+Eh5VfdEo2NuoJ8lb5J+r4zyq7N
BBnxL0Ml+vS+s8uDfrqjgfcwgfQwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBS7sN6hWDOI
mqSKmd6+veuv2sskqzBGBggrBgEFBQcBAQQ6MDgwNgYIKwYBBQUHMAGGKmh0dHA6Ly9vY3NwLmFw
cGxlLmNvbS9vY3NwMDMtYXBwbGVyb290Y2FnMzA3BgNVHR8EMDAuMCygKqAohiZodHRwOi8vY3Js
LmFwcGxlLmNvbS9hcHBsZXJvb3RjYWczLmNybDAdBgNVHQ4EFgQU2Rf+S2eQOEuS9NvO1VeAFAuP
PckwDgYDVR0PAQH/BAQDAgEGMBAGCiqGSIb3Y2QGAgMEAgUAMAoGCCqGSM49BAMDA2gAMGUCMQCN
b6afoeDk7FtOc4qSfz14U5iP9NofWB7DdUr+OKhMKoMaGqoNpmRt4bmT6NFVTO0CMGc7LLTh6DcH
d8vV7HaoGjpVOz81asjF5pKw4WG+gElp5F8rqWzhEQKqzGHZOLdzSjCCAkMwggHJoAMCAQICCC3F
/IjSxUuVMAoGCCqGSM49BAMDMGcxGzAZBgNVBAMMEkFwcGxlIFJvb3QgQ0EgLSBHMzEmMCQGA1UE
CwwdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJ
BgNVBAYTAlVTMB4XDTE0MDQzMDE4MTkwNloXDTM5MDQzMDE4MTkwNlowZzEbMBkGA1UEAwwSQXBw
bGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTET
MBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAASY
6S89QHKk7ZMicoETHN0QlfHFo05x3BQW2Q7lpgUqd2R7X04407scRLV/9R+2MmJdyemEW08wTxFa
AP1YWAyl9Q8sTQdHE3Xal5eXbzFc7SudeyA72LlU2V6ZpDpRCjGjQjBAMB0GA1UdDgQWBBS7sN6h
WDOImqSKmd6+veuv2sskqzAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjO
PQQDAwNoADBlAjEAg+nBxBZeGl00GNnt7/RsDgBGS7jfskYRxQ/95nqMoaZrzsID1Jz1k8Z0uGrf
qiMVAjBtZooQytQN1E/NjUM+tIpjpTNu423aF7dkH8hTJvmIYnQ5Cxdby1GoDOgYA+eisigAADGB
/DCB+QIBATCBkDB8MTAwLgYDVQQDDCdBcHBsZSBBcHBsaWNhdGlvbiBJbnRlZ3JhdGlvbiBDQSA1
IC0gRzExJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApB
cHBsZSBJbmMuMQswCQYDVQQGEwJVUwIQfc2ZUS2Mfc0WC94OOIF6QjANBglghkgBZQMEAgEFADAK
BggqhkjOPQQDAgRGMEQCICDRBwL6EXnsaAyzRlUAprVpCVEQPbmEqS5SnOH0MKUpAiBpPwpQmtHC
jZDbJ+wHnQ9KNWimtKsiJgn+un48tVlFSgAAAAAAAGhhdXRoRGF0YVikyj3cO094ro3BWWx1ax19
Jg0jKzZrOT8xG6xW0D0QOqxAAAAAAGFwcGF0dGVzdGRldmVsb3AAILP9d+DG3hBGQ2Sgrzk3/o2Y
DYaaA8HV2fHCn08pvBVIpQECAyYgASFYINRtEx32xM1MIen5W+E+s4hJYEGrrG97PR7ZZM2gUd3W
IlggI9zsEDRBFHoG506zbAmxd20vHxcbsKY4XX9HEDm0r+8=`),
};
const PROD = {
  keyId: b64("SC86LZmoFbL/KxWfezr7ihgEdLHK8ZrDbTwMtAkBCbM="),
  challenge: b64("ZGU1ZTAzNTktODRmNy00ZGQ3LWE5OGQtNTM2M2U5NDE1ZmIx"),
  attestation: b64(`
o2NmbXRvYXBwbGUtYXBwYXR0ZXN0Z2F0dFN0bXSiY3g1Y4JZAzgwggM0MIICuqADAgECAgYBjYVm
/04wCgYIKoZIzj0EAwIwTzEjMCEGA1UEAwwaQXBwbGUgQXBwIEF0dGVzdGF0aW9uIENBIDExEzAR
BgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwHhcNMjQwMjA2MjEwODU2WhcN
MjQxMjIxMTI0MjU2WjCBkTFJMEcGA1UEAwxANDgyZjNhMmQ5OWE4MTViMmZmMmIxNTlmN2IzYWZi
OGExODA0NzRiMWNhZjE5YWMzNmQzYzBjYjQwOTAxMDliMzEaMBgGA1UECwwRQUFBIENlcnRpZmlj
YXRpb24xEzARBgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAATZgp7Aml8r0OItfeXeYu+8qIKJPFUMmoWYu7tMd6w/GWFjqyNY+Mp1
FGika2RdQwAFMfyUdgBNeVv9gx3lViqGo4IBPTCCATkwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8E
BAMCBPAwgYoGCSqGSIb3Y2QIBQR9MHukAwIBCr+JMAMCAQG/iTEDAgEAv4kyAwIBAb+JMwMCAQG/
iTQrBClWOEg2TFE5NDQ4LmlvLnVlYmVsYWNrZXIuQXBwQXR0ZXN0RXhhbXBsZaUGBARza3Mgv4k2
AwIBBb+JNwMCAQC/iTkDAgEAv4k6AwIBAL+JOwMCAQAwVwYJKoZIhvdjZAgHBEowSL+KeAgEBjE3
LjIuMb+IUAcCBQD/////v4p7BwQFMjFDNja/in0IBAYxNy4yLjG/in4DAgEAv4sMDwQNMjEuMy42
Ni4wLjAsMDAzBgkqhkiG92NkCAIEJjAkoSIEIBwIwAN2H8j5gX6W4cgE7HGoHGurrAvt0S62royY
kPclMAoGCCqGSM49BAMCA2gAMGUCMQDeNNEsh782FcjkD1biify1dyH1zeJYXNz87XmQeRsN2Vc2
e8jifwcpp5SBtCMyXdoCMEtky4mPcswhzsy6egQgJjKbk1qdyewD+sA8vNNKb+CJBpxdB1lMC70E
2A8C6MFmP1kCRzCCAkMwggHIoAMCAQICEAm6xeG8QBrZ1FOVvDgaCFQwCgYIKoZIzj0EAwMwUjEm
MCQGA1UEAwwdQXBwbGUgQXBwIEF0dGVzdGF0aW9uIFJvb3QgQ0ExEzARBgNVBAoMCkFwcGxlIElu
Yy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwHhcNMjAwMzE4MTgzOTU1WhcNMzAwMzEzMDAwMDAwWjBP
MSMwIQYDVQQDDBpBcHBsZSBBcHAgQXR0ZXN0YXRpb24gQ0EgMTETMBEGA1UECgwKQXBwbGUgSW5j
LjETMBEGA1UECAwKQ2FsaWZvcm5pYTB2MBAGByqGSM49AgEGBSuBBAAiA2IABK5bN6B3TXmyNY9A
59HyJibxwl/vF4At6rOCalmHT/jSrRUleJqiZgQZEki2PLlnBp6Y02O9XjcPv6COMp6Ac6mF53Ru
o1mi9m8p2zKvRV4hFljVZ6+eJn6yYU3CGmbOmaNmMGQwEgYDVR0TAQH/BAgwBgEB/wIBADAfBgNV
HSMEGDAWgBSskRBTM72+aEH/pwyp5frq5eWKoTAdBgNVHQ4EFgQUPuNdHAQZqcm0MfiEdNbh4Vdy
45swDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2kAMGYCMQC7voiNc40FAs+8/WZtCVdQNbzW
hyw/hDBJJint0fkU6HmZHJrota7406hUM/e2DQYCMQCrOO3QzIHtAKRSw7pE+ZNjZVP+zCl/LrTf
n16+WkrKtplcS4IN+QQ4b3gHu1iUObdncmVjZWlwdFkOsjCABgkqhkiG9w0BBwKggDCAAgEBMQ8w
DQYJYIZIAWUDBAIBBQAwgAYJKoZIhvcNAQcBoIAkgASCA+gxggRtMDECAQICAQEEKVY4SDZMUTk0
NDguaW8udWViZWxhY2tlci5BcHBBdHRlc3RFeGFtcGxlMIIDQgIBAwIBAQSCAzgwggM0MIICuqAD
AgECAgYBjYVm/04wCgYIKoZIzj0EAwIwTzEjMCEGA1UEAwwaQXBwbGUgQXBwIEF0dGVzdGF0aW9u
IENBIDExEzARBgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwHhcNMjQwMjA2
MjEwODU2WhcNMjQxMjIxMTI0MjU2WjCBkTFJMEcGA1UEAwxANDgyZjNhMmQ5OWE4MTViMmZmMmIx
NTlmN2IzYWZiOGExODA0NzRiMWNhZjE5YWMzNmQzYzBjYjQwOTAxMDliMzEaMBgGA1UECwwRQUFB
IENlcnRpZmljYXRpb24xEzARBgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATZgp7Aml8r0OItfeXeYu+8qIKJPFUMmoWYu7tMd6w/
GWFjqyNY+Mp1FGika2RdQwAFMfyUdgBNeVv9gx3lViqGo4IBPTCCATkwDAYDVR0TAQH/BAIwADAO
BgNVHQ8BAf8EBAMCBPAwgYoGCSqGSIb3Y2QIBQR9MHukAwIBCr+JMAMCAQG/iTEDAgEAv4kyAwIB
Ab+JMwMCAQG/iTQrBClWOEg2TFE5NDQ4LmlvLnVlYmVsYWNrZXIuQXBwQXR0ZXN0RXhhbXBsZaUG
BARza3Mgv4k2AwIBBb+JNwMCAQC/iTkDAgEAv4k6AwIBAL+JOwMCAQAwVwYJKoZIhvdjZAgHBEow
SL+KeAgEBjE3LjIuMb+IUAcCBQD/////v4p7BwQFMjFDNja/in0IBAYxNy4yLjG/in4DAgEAv4sM
DwQNMjEuMy42Ni4wLjAsMDAzBgkqhkiG92NkCAIEJjAkoSIEIBwIwAN2H8j5gX6W4cgE7HGoHGur
rAvt0S62royYkPclMAoGCCqGSM49BAMCA2gAMGUCMQDeNNEsh782FcjkD1biify1dyH1zeJYXNz8
7XmQeRsN2Vc2e8jifwcpp5SBtCMyXdoCMEtky4mPcswhzsy6egQgJjKbk1qdyewD+sA8vNNKb+CJ
BpxdB1lMC70E2A8C6MFmPzAoAgEEAgEBBCA+nvULf/D5hTBPe2YIlcTC2gNOQ9r7OFtxUomNImwA
NzBgAgEFAgEBBFhjZjhsbVRXS3JHRTdORnl6c0RBY0JmeFJQczY5RmVYcUNEUU5OTXljSTJ1Q2NL
SHI3TGJiMER2BIGJNzB6aTR1eUFVNEY3eGdCcHFBYVh1anZGUStFVkgrUT09MA4CAQYCAQEEBkFU
VEVTVDASAgEHAgEBBApwcm9kdWN0aW9uMCACAQwCAQEEGDIwMjQtMDItMDdUMjE6MDg6NTYuMzA4
WjAgAgEVAgEBBBgyMDI0LTA1LTA3VDIxOjA4OjU2LjMwOFoAAAAAAACggDCCA60wggNUoAMCAQIC
EH3NmVEtjH3NFgveDjiBekIwCgYIKoZIzj0EAwIwfDEwMC4GA1UEAwwnQXBwbGUgQXBwbGljYXRp
b24gSW50ZWdyYXRpb24gQ0EgNSAtIEcxMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1
dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMjMwMzA4MTUyOTE3
WhcNMjQwNDA2MTUyOTE2WjBaMTYwNAYDVQQDDC1BcHBsaWNhdGlvbiBBdHRlc3RhdGlvbiBGcmF1
ZCBSZWNlaXB0IFNpZ25pbmcxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAE2pgoZ+9d0imsG72+nHEJ7T/XS6UZeRiwRGwaMi/mVldJ7Pmx
u9UEcwJs5pTYHdPICN2Cfh6zy/vx/Sop4n8Q/aOCAdgwggHUMAwGA1UdEwEB/wQCMAAwHwYDVR0j
BBgwFoAU2Rf+S2eQOEuS9NvO1VeAFAuPPckwQwYIKwYBBQUHAQEENzA1MDMGCCsGAQUFBzABhido
dHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFhaWNhNWcxMDEwggEcBgNVHSAEggETMIIBDzCC
AQsGCSqGSIb3Y2QFATCB/TCBwwYIKwYBBQUHAgIwgbYMgbNSZWxpYW5jZSBvbiB0aGlzIGNlcnRp
ZmljYXRlIGJ5IGFueSBwYXJ0eSBhc3N1bWVzIGFjY2VwdGFuY2Ugb2YgdGhlIHRoZW4gYXBwbGlj
YWJsZSBzdGFuZGFyZCB0ZXJtcyBhbmQgY29uZGl0aW9ucyBvZiB1c2UsIGNlcnRpZmljYXRlIHBv
bGljeSBhbmQgY2VydGlmaWNhdGlvbiBwcmFjdGljZSBzdGF0ZW1lbnRzLjA1BggrBgEFBQcCARYp
aHR0cDovL3d3dy5hcHBsZS5jb20vY2VydGlmaWNhdGVhdXRob3JpdHkwHQYDVR0OBBYEFEzxp58Q
YYoaOWTMbebbOwdil3a9MA4GA1UdDwEB/wQEAwIHgDAPBgkqhkiG92NkDA8EAgUAMAoGCCqGSM49
BAMCA0cAMEQCIHrbZOJ1nE8FFv8sSdvzkCwvESymd45Qggp0g5ysO5vsAiBFNcdgKjJATfkqgWf8
l7Zy4AmZ1CmKlucFy+0JcBdQjTCCAvkwggJ/oAMCAQICEFb7g9Qr/43DN5kjtVqubr0wCgYIKoZI
zj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0
aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcN
MTkwMzIyMTc1MzMzWhcNMzQwMzIyMDAwMDAwWjB8MTAwLgYDVQQDDCdBcHBsZSBBcHBsaWNhdGlv
biBJbnRlZ3JhdGlvbiBDQSA1IC0gRzExJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0
aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABJLOY719hrGrKAo7HOGv+wSUgJGs9jHfpssoNW9ES+Eh5VfdEo2NuoJ8lb5J+r4z
yq7NBBnxL0Ml+vS+s8uDfrqjgfcwgfQwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBS7sN6h
WDOImqSKmd6+veuv2sskqzBGBggrBgEFBQcBAQQ6MDgwNgYIKwYBBQUHMAGGKmh0dHA6Ly9vY3Nw
LmFwcGxlLmNvbS9vY3NwMDMtYXBwbGVyb290Y2FnMzA3BgNVHR8EMDAuMCygKqAohiZodHRwOi8v
Y3JsLmFwcGxlLmNvbS9hcHBsZXJvb3RjYWczLmNybDAdBgNVHQ4EFgQU2Rf+S2eQOEuS9NvO1VeA
FAuPPckwDgYDVR0PAQH/BAQDAgEGMBAGCiqGSIb3Y2QGAgMEAgUAMAoGCCqGSM49BAMDA2gAMGUC
MQCNb6afoeDk7FtOc4qSfz14U5iP9NofWB7DdUr+OKhMKoMaGqoNpmRt4bmT6NFVTO0CMGc7LLTh
6DcHd8vV7HaoGjpVOz81asjF5pKw4WG+gElp5F8rqWzhEQKqzGHZOLdzSjCCAkMwggHJoAMCAQIC
CC3F/IjSxUuVMAoGCCqGSM49BAMDMGcxGzAZBgNVBAMMEkFwcGxlIFJvb3QgQ0EgLSBHMzEmMCQG
A1UECwwdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxEzARBgNVBAoMCkFwcGxlIEluYy4x
CzAJBgNVBAYTAlVTMB4XDTE0MDQzMDE4MTkwNloXDTM5MDQzMDE4MTkwNlowZzEbMBkGA1UEAwwS
QXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0
eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwdjAQBgcqhkjOPQIBBgUrgQQAIgNi
AASY6S89QHKk7ZMicoETHN0QlfHFo05x3BQW2Q7lpgUqd2R7X04407scRLV/9R+2MmJdyemEW08w
TxFaAP1YWAyl9Q8sTQdHE3Xal5eXbzFc7SudeyA72LlU2V6ZpDpRCjGjQjBAMB0GA1UdDgQWBBS7
sN6hWDOImqSKmd6+veuv2sskqzAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggq
hkjOPQQDAwNoADBlAjEAg+nBxBZeGl00GNnt7/RsDgBGS7jfskYRxQ/95nqMoaZrzsID1Jz1k8Z0
uGrfqiMVAjBtZooQytQN1E/NjUM+tIpjpTNu423aF7dkH8hTJvmIYnQ5Cxdby1GoDOgYA+eisigA
ADGB/DCB+QIBATCBkDB8MTAwLgYDVQQDDCdBcHBsZSBBcHBsaWNhdGlvbiBJbnRlZ3JhdGlvbiBD
QSA1IC0gRzExJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQK
DApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUwIQfc2ZUS2Mfc0WC94OOIF6QjANBglghkgBZQMEAgEF
ADAKBggqhkjOPQQDAgRGMEQCIHSUEAahN7NurrzYZn0Jdof4HOHYYoWEdF143LiKZtyQAiAmQTit
B7NJuQeGPmoGdR6eEk+LcvfJK5CHYQdzJA6X+gAAAAAAAGhhdXRoRGF0YVikyj3cO094ro3BWWx1
ax19Jg0jKzZrOT8xG6xW0D0QOqxAAAAAAGFwcGF0dGVzdAAAAAAAAAAAIEgvOi2ZqBWy/ysVn3s6
+4oYBHSxyvGaw208DLQJAQmzpQECAyYgASFYINmCnsCaXyvQ4i195d5i77yogok8VQyahZi7u0x3
rD8ZIlggYWOrI1j4ynUUaKRrZF1DAAUx/JR2AE15W/2DHeVWKoY=`),
};

const ASSERTION = {
  assertion: b64(`
omlzaWduYXR1cmVYRzBFAiBB8BGAwkmFCg1M5J0mOYEun0SUN1/lse79/7ypG9WiMQIhAIHvqj7e
g59B1PMFX1CN4GMGlsgfFtdL30pHCf7G/dNRcWF1dGhlbnRpY2F0b3JEYXRhWCXKPdw7T3iujcFZ
bHVrHX0mDSMrNms5PzEbrFbQPRA6rEAAAAAB`),
  clientData: utf8(
    '{"subject":"Lorem ipsum","message":"Lorem ipsum dolor sit amet, consectetur adipiscing elit."}',
  ),
  // The fixture's PEM key is P-256 SPKI DER: the last 65 bytes are the point.
  publicKey: b64(`
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEg69t2YzgcPTLUx8Zgu+rbcikeaEL
8Ppb+HG0QTIulz8YUB9tgv1pDRruWk87nZC3our56pzIWaqXEbaWyamdzA==`).slice(-65),
  previousCounter: 0,
  appId: APP_ID,
};

function throws(fn: () => unknown, reason: AppAttestFailure) {
  assertEquals(assertThrows(fn, AppAttestError).reason, reason);
}

const dev = {
  ...DEV,
  attestationObject: DEV.attestation,
  appId: APP_ID,
  production: false,
  now: NOW,
};
const prod = {
  ...PROD,
  attestationObject: PROD.attestation,
  appId: APP_ID,
  production: true,
  now: NOW,
};

// Re-encodes the development attestation after `edit` changes it.
// deno-lint-ignore no-explicit-any
function mutated(edit: (o: any) => void): Uint8Array {
  // decodeCbor returns views into its input: decode a copy.
  // deno-lint-ignore no-explicit-any
  const o = decodeCbor(DEV.attestation.slice()) as any;
  edit(o);
  return encodeCbor(o);
}

Deno.test("development attestation verifies", () => {
  const { publicKey, receipt } = verifyAttestation(dev);
  assertEquals(publicKey.length, 65); // uncompressed P-256 point
  assertEquals(receipt.length > 0, true);
});

Deno.test("production attestation verifies", () => {
  assertEquals(verifyAttestation(prod).publicKey.length, 65);
});

Deno.test("re-encoding the attestation unchanged still verifies", () => {
  verifyAttestation({ ...dev, attestationObject: mutated(() => {}) });
});

Deno.test("garbage is bad_format", () => {
  for (const bytes of [[], [0xa0], [0xff], [0x01]]) {
    throws(
      () =>
        verifyAttestation({ ...dev, attestationObject: new Uint8Array(bytes) }),
      "bad_format",
    );
  }
  const notACert = mutated((o) => {
    o.attStmt.x5c[0] = new Uint8Array([1, 2, 3]);
  });
  throws(
    () => verifyAttestation({ ...dev, attestationObject: notACert }),
    "bad_format",
  );
});

Deno.test("wrong challenge", () => {
  throws(
    () => verifyAttestation({ ...dev, challenge: utf8("other") }),
    "nonce_mismatch",
  );
});

Deno.test("wrong appId", () => {
  throws(
    () => verifyAttestation({ ...dev, appId: "V8H6LQ9448.com.example.other" }),
    "app_id_mismatch",
  );
});

Deno.test("wrong keyId", () => {
  throws(
    () => verifyAttestation({ ...dev, keyId: PROD.keyId }),
    "key_id_mismatch",
  );
});

Deno.test("wrong environment", () => {
  throws(
    () => verifyAttestation({ ...dev, production: true }),
    "aaguid_mismatch",
  );
  throws(
    () => verifyAttestation({ ...prod, production: false }),
    "aaguid_mismatch",
  );
});

Deno.test("tampered authData", () => {
  const attestationObject = mutated((o) => {
    o.authData[36] = 1; // counter 0 -> 1
  });
  throws(
    () => verifyAttestation({ ...dev, attestationObject }),
    "nonce_mismatch",
  );
});

Deno.test("broken chain", () => {
  const badSignature = mutated((o) => {
    o.attStmt.x5c[0][o.attStmt.x5c[0].length - 1] ^= 1;
  });
  throws(
    () => verifyAttestation({ ...dev, attestationObject: badSignature }),
    "chain_invalid",
  );
  const swapped = mutated((o) => o.attStmt.x5c.reverse());
  throws(
    () => verifyAttestation({ ...dev, attestationObject: swapped }),
    "chain_invalid",
  );
});

Deno.test("expired chain", () => {
  // The development credential certificate expired on 2025-01-08.
  throws(
    () => verifyAttestation({ ...dev, now: new Date("2025-02-01T00:00:00Z") }),
    "cert_expired",
  );
});

Deno.test("assertion verifies and returns the counter", () => {
  assertEquals(verifyAssertion(ASSERTION), { counter: 1 });
});

Deno.test("assertion counter replay", () => {
  throws(
    () => verifyAssertion({ ...ASSERTION, previousCounter: 1 }),
    "counter_replay",
  );
});

Deno.test("assertion bad signature", () => {
  throws(
    () => verifyAssertion({ ...ASSERTION, clientData: utf8("{}") }),
    "bad_signature",
  );
  const otherKey = verifyAttestation(dev).publicKey;
  throws(
    () => verifyAssertion({ ...ASSERTION, publicKey: otherKey }),
    "bad_signature",
  );
});

Deno.test("assertion wrong appId", () => {
  throws(
    () =>
      verifyAssertion({ ...ASSERTION, appId: "V8H6LQ9448.com.example.other" }),
    "app_id_mismatch",
  );
});
