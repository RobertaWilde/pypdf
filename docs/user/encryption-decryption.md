# Encryption and Decryption of PDFs

PDF encryption makes use of [`RC4`](https://en.wikipedia.org/wiki/RC4) and
[`AES`](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) algorithms
with different key length. `pypdf` supports all of them until `PDF-2.0`, which
is the latest PDF standard.

`pypdf` use an extra dependency to do encryption or decryption for `AES` algorithms.
We recommend [`pyca/cryptography`](https://cryptography.io/en/latest/). Alternatively,
you can use [`pycryptodome`](https://pypi.org/project/pycryptodome/).

```{note}
Please see the note in the [installation guide](installation.md)
for installing the extra dependencies if interacting with PDFs that use AES.
```

## Encrypt

You can encrypt a PDF by using a password:

```{testsetup}
pypdf_test_setup("user/encryption-decryption", {
    "example.pdf": "../resources/example.pdf",
    "encrypted-file.pdf": "../resources/encrypted-file.pdf",
})
```

```{testcode}
from pypdf import PdfReader, PdfWriter

reader = PdfReader("example.pdf")
writer = PdfWriter(clone_from=reader)

# Add a password to the new PDF
writer.encrypt("my-secret-password", algorithm="AES-256")

# Save the new PDF to a file
writer.write("out-encrypt.pdf")
```

The algorithm can be one of `RC4-40`, `RC4-128`, `AES-128`, `AES-256-R5`, `AES-256`.
We recommend using `AES-256-R5`.

```{warning}
pypdf uses `RC4` by default for compatibility if you omit the "algorithm" parameter.
Since `RC4` is insecure, you should use `AES` algorithms.
```

## User Access Permissions

The `/P` encryption dictionary entry stores the user-access permission bits as
a 32-bit integer. Use
{py:class}`~pypdf.constants.UserAccessPermissions` to combine the meaningful
flags:

- `UserAccessPermissions.PRINT`: printing.
- `UserAccessPermissions.EXTRACT`: copying or extracting text and graphics.
- `UserAccessPermissions.MODIFY`: modifying document contents.
- Additional fine-grained flags control annotations, form filling, accessibility
  extraction, and page assembly.

```python
from pypdf import PdfWriter
from pypdf.constants import UserAccessPermissions as Permissions

writer = PdfWriter(clone_from="example.pdf")
writer.encrypt(
    user_password="",
    owner_password="owner-password",
    permissions_flag=Permissions.PRINT | Permissions.EXTRACT,
    algorithm="AES-256",
)
writer.write("print-and-copy-only.pdf")
```

After opening the resulting document with the user password, pypdf resolves the
permission bits and enforces them on its high-level operations. The
{py:attr}`~pypdf.PdfReader.can_print`,
{py:attr}`~pypdf.PdfReader.can_copy`, and
{py:attr}`~pypdf.PdfReader.can_modify` properties report the current policy.
{py:meth}`~pypdf.PdfDocCommon.check_permission` raises
{py:class}`~pypdf.PdfPermissionError` (which also inherits from the built-in
`PermissionError`) when an operation requires a denied bit.

```python
from pypdf import PdfPermissionError, PdfReader
from pypdf.constants import UserAccessPermissions as Permissions

reader = PdfReader("print-and-copy-only.pdf", password="")

assert reader.can_print is True
assert reader.can_copy is True
assert reader.can_modify is False

reader.check_permission(Permissions.PRINT, "print")

try:
    # Modification is not granted by PRINT | EXTRACT.
    writer = PdfWriter(clone_from=reader)
    writer.add_page(reader.pages[0])
except PdfPermissionError as exc:
    print(exc)
```

Text extraction and image access honor the copy/extraction bits, while common
writer operations such as adding pages, metadata, annotations, attachments,
outline entries, URI links, page labels, and form-field updates honor the
corresponding modification bits. A writer cloned from a restricted reader
inherits the resolved policy, so cloning and then modifying the cloned document
cannot bypass the check.

Opening a document with the owner password grants all permissions. Unencrypted
documents have no permission policy and keep their previous behavior. The
`enforce_permissions=False` constructor argument can disable the guards for
trusted callers that need direct low-level object access.

PDF permission bits are policy instructions for PDF viewers and processors;
pypdf is not a renderer or print driver and therefore cannot itself invoke the
operating-system print dialog. The enforcement described here applies to the
high-level pypdf APIs. Code that directly resolves and decrypts PDF objects
still has access to the decrypted content, as is inherent to any library that
holds the decryption key.

## Decrypt

You can decrypt a PDF using the appropriate password:

```{testcode}
from pypdf import PdfReader, PdfWriter

reader = PdfReader("encrypted-file.pdf")

if reader.is_encrypted:
    reader.decrypt("test")  # secret password

writer = PdfWriter(clone_from=reader)

# Save the new PDF to a file
writer.write("out-decrypt.pdf")
```
