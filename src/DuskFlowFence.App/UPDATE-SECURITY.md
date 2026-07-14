# Update authenticity contract

DuskFlowFence enables its GitHub Releases update path only in a formal release
build. The App project requires all of the following MSBuild properties together:

- `DuskFlowFenceReleaseBuild=true`
- `DuskFlowFenceRepositoryOwner`
- `DuskFlowFenceRepositoryName`
- `DuskFlowFenceWindowsX64AssetName=DuskFlowFence-Setup-x64.exe`
- `DuskFlowFenceUpdateSignerSpkiSha256`, exactly 64 hexadecimal characters

The last property is the uppercase SHA-256 digest of the DER-encoded
SubjectPublicKeyInfo returned by
`X509Certificate2.PublicKey.ExportSubjectPublicKeyInfo()` for the code-signing
certificate. It is emitted as the assembly metadata key
`DuskFlowFence.UpdateSignerSpkiSha256`.

At runtime the update path fails closed unless all metadata is present. After
the existing asset-name, size, and SHA-256 checks, Windows `WinVerifyTrust`
must accept the installer under the Authenticode policy. The signer leaf
certificate is then read from that same trust-provider state and its SPKI
SHA-256 is compared with the embedded pin in fixed time. The App repeats the
Authenticode and pin check immediately before elevation while the verified
package and every ancestor directory remain pinned by open handles.

Normal developer and local-validation builds emit none of the update metadata,
make no update-feed request, and reject any direct attempt to prepare an update.
