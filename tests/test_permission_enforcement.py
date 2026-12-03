"""Acceptance tests for PDF permission-bit parsing and enforcement."""

from io import BytesIO
from pathlib import Path

import pytest

from pypdf import PdfPermissionError, PdfReader, PdfWriter
from pypdf._crypt_providers import crypt_provider
from pypdf.constants import UserAccessPermissions as Permissions
from tests import RESOURCE_ROOT

SOURCE_PDF = RESOURCE_ROOT / "encryption" / "unencrypted.pdf"
FORM_PDF = RESOURCE_ROOT / "form.pdf"
SOURCE_TEXT = PdfReader(SOURCE_PDF).pages[0].extract_text()
OWNER_PASSWORD = "owner-password-for-permission-tests"
USER_PASSWORD = ""

HAS_AES = crypt_provider[0] in {"cryptography", "pycryptodome"}


PERMISSION_CASES = [
    (Permissions.PRINT, True, False, False, "print-only"),
    (Permissions.EXTRACT, False, True, False, "copy-only"),
    (Permissions.MODIFY, False, False, True, "modify-only"),
]


def create_permission_pdf(
    tmp_path: Path,
    permissions: Permissions,
    *,
    source: Path = SOURCE_PDF,
    algorithm: str = "RC4-128",
    user_password: str = USER_PASSWORD,
) -> Path:
    writer = PdfWriter(clone_from=source)
    writer.encrypt(
        user_password,
        OWNER_PASSWORD,
        permissions_flag=permissions,
        algorithm=algorithm,
    )
    path = tmp_path / f"permissions-{algorithm.replace('-', '_')}-{int(permissions)}.pdf"
    writer.write(path)
    return path


def open_as_user(path: Path, **kwargs: object) -> PdfReader:
    return PdfReader(path, password=USER_PASSWORD, **kwargs)  # type: ignore[arg-type]


def test_permission_error_is_public_and_standard_compatible() -> None:
    assert issubclass(PdfPermissionError, PermissionError)
    assert issubclass(PdfPermissionError, Exception)


def test_permission_bits_are_parsed_from_p_dict(tmp_path: Path) -> None:
    permissions = Permissions.PRINT | Permissions.FILL_FORM_FIELDS
    path = create_permission_pdf(tmp_path, permissions)
    reader = open_as_user(path)

    assert reader.is_encrypted
    assert reader.user_access_permissions == permissions
    assert reader.effective_user_access_permissions == permissions
    assert reader._encryption.permissions == int(permissions)


@pytest.mark.parametrize(
    ("permissions", "print_allowed", "copy_allowed", "modify_allowed"),
    [case[:4] for case in PERMISSION_CASES],
    ids=[case[4] for case in PERMISSION_CASES],
)
def test_three_permission_combinations(
    tmp_path: Path,
    permissions: Permissions,
    print_allowed: bool,
    copy_allowed: bool,
    modify_allowed: bool,
) -> None:
    path = create_permission_pdf(tmp_path, permissions)
    reader = open_as_user(path)

    assert reader.user_access_permissions == permissions
    assert reader.can_print is print_allowed
    assert reader.can_copy is copy_allowed
    assert reader.can_modify is modify_allowed

    if print_allowed:
        reader.check_permission(Permissions.PRINT, "print")
    else:
        with pytest.raises(PdfPermissionError, match="print") as exc_info:
            reader.check_permission(Permissions.PRINT, "print")
        assert isinstance(exc_info.value, PermissionError)

    page = reader.pages[0]
    if copy_allowed:
        assert page.extract_text() == SOURCE_TEXT
        assert page.images is not None
    else:
        with pytest.raises(PdfPermissionError, match=r"extract text|copy"):
            page.extract_text()
        with pytest.raises(PdfPermissionError, match=r"extract images|copy"):
            page.images

    writer = PdfWriter(clone_from=reader)
    assert writer.effective_user_access_permissions == permissions

    if modify_allowed:
        writer.check_permission(Permissions.MODIFY, "modify")
        writer.add_page(reader.pages[0])
        writer.add_metadata({"/Title": "permission acceptance"})
        output = BytesIO()
        writer.write(output)
        output.seek(0)
        reopened = PdfReader(output)
        assert len(reopened.pages) == 2
    else:
        with pytest.raises(PdfPermissionError, match=r"add or insert page|modify"):
            writer.add_page(reader.pages[0])
        with pytest.raises(PdfPermissionError, match=r"metadata|modify"):
            writer.add_metadata({"/Title": "permission acceptance"})
        with pytest.raises(PdfPermissionError):
            writer.check_permission(Permissions.MODIFY, "modify")


def test_mixed_print_and_copy_allows_those_but_denies_modify(
    tmp_path: Path,
) -> None:
    permissions = Permissions.PRINT | Permissions.EXTRACT
    reader = open_as_user(create_permission_pdf(tmp_path, permissions))

    assert reader.can_print is True
    assert reader.can_copy is True
    assert reader.can_modify is False
    assert reader.pages[0].extract_text() == SOURCE_TEXT

    writer = PdfWriter(clone_from=reader)
    with pytest.raises(PdfPermissionError):
        writer.add_page(reader.pages[0])


def test_named_operation_guard_maps_print_copy_and_modify(tmp_path: Path) -> None:
    reader = open_as_user(create_permission_pdf(tmp_path, Permissions.PRINT))

    reader.check_operation("print")
    with pytest.raises(PdfPermissionError):
        reader.check_operation("copy")
    with pytest.raises(PdfPermissionError):
        reader.check_operation("modify")
    with pytest.raises(ValueError, match="Unknown permission operation"):
        reader.check_operation("something-else")


def test_direct_mutation_and_extraction_entry_points_are_guarded(
    tmp_path: Path,
) -> None:
    reader = open_as_user(create_permission_pdf(tmp_path, Permissions.PRINT))
    writer = PdfWriter(clone_from=reader)
    page = writer.pages[0]

    with pytest.raises(PdfPermissionError):
        writer.xmp_metadata = b"<x:xmpmeta xmlns:x='adobe:ns:meta/'/>"
    with pytest.raises(PdfPermissionError):
        writer.open_destination = None
    with pytest.raises(PdfPermissionError):
        page.annotations = None
    with pytest.raises(PdfPermissionError):
        reader.attachments
    with pytest.raises(PdfPermissionError):
        reader.add_form_topname("restricted-top")


def test_owner_password_bypasses_user_permission_restrictions(
    tmp_path: Path,
) -> None:
    path = create_permission_pdf(tmp_path, Permissions.PRINT)
    reader = PdfReader(path, password=OWNER_PASSWORD)

    assert reader.decrypt(OWNER_PASSWORD) == 2  # PasswordType.OWNER_PASSWORD
    assert reader.can_print is True
    assert reader.can_copy is True
    assert reader.can_modify is True
    assert reader.pages[0].extract_text() == SOURCE_TEXT

    writer = PdfWriter(clone_from=reader)
    writer.add_page(reader.pages[0])
    output = BytesIO()
    writer.write(output)
    assert output.getvalue().startswith(b"%PDF-")


def test_unencrypted_document_behavior_is_unchanged() -> None:
    reader = PdfReader(SOURCE_PDF)

    assert reader.is_encrypted is False
    assert reader.user_access_permissions is None
    assert reader.effective_user_access_permissions is None
    assert reader.can_print is True
    assert reader.can_copy is True
    assert reader.can_modify is True
    reader.check_permission(
        Permissions.PRINT | Permissions.EXTRACT | Permissions.MODIFY,
        "all acceptance operations",
    )
    assert reader.pages[0].extract_text() == SOURCE_TEXT

    writer = PdfWriter(clone_from=SOURCE_PDF)
    writer.add_page(reader.pages[0])
    writer.add_metadata({"/Title": "unencrypted unchanged"})
    output = BytesIO()
    writer.write(output)
    output.seek(0)
    assert len(PdfReader(output).pages) == 2


@pytest.mark.parametrize("operation", ["append", "merge", "append_pages_from_reader"])
def test_merge_entry_points_enforce_source_permissions(tmp_path: Path, operation: str) -> None:
    path = create_permission_pdf(tmp_path, Permissions.PRINT)
    reader = open_as_user(path)
    writer = PdfWriter()

    with pytest.raises(PdfPermissionError, match=r"restricted document|restricted reader"):
        if operation == "append":
            writer.append(reader)
        elif operation == "merge":
            writer.merge(None, reader)
        else:
            writer.append_pages_from_reader(reader)


def test_copy_permission_allows_page_import_without_modify_bit(
    tmp_path: Path,
) -> None:
    path = create_permission_pdf(tmp_path, Permissions.EXTRACT)
    reader = open_as_user(path)
    writer = PdfWriter()

    writer.append(reader)
    assert len(writer.pages) == 1


def test_assemble_bit_allows_page_addition(
    tmp_path: Path,
) -> None:
    path = create_permission_pdf(tmp_path, Permissions.ASSEMBLE_DOC)
    reader = open_as_user(path)
    writer = PdfWriter(clone_from=reader)

    writer.add_page(reader.pages[0])
    assert len(writer.pages) == 2


@pytest.mark.parametrize(
    ("permissions", "allowed"),
    [
        (Permissions.PRINT, False),
        (Permissions.EXTRACT, True),
        (Permissions.MODIFY, True),
    ],
    ids=["print-only", "copy-only", "modify-only"],
)
def test_blank_writer_add_page_checks_source_document(
    tmp_path: Path, permissions: Permissions, allowed: bool
) -> None:
    reader = open_as_user(create_permission_pdf(tmp_path, permissions))
    writer = PdfWriter()

    if allowed:
        writer.add_page(reader.pages[0])
        assert len(writer.pages) == 1
    else:
        with pytest.raises(PdfPermissionError, match=r"import a page from a restricted document"):
            writer.add_page(reader.pages[0])


def test_permission_enforcement_can_be_disabled_for_trusted_callers(
    tmp_path: Path,
) -> None:
    path = create_permission_pdf(tmp_path, Permissions.PRINT)
    reader = open_as_user(path, enforce_permissions=False)

    assert reader.can_copy is True  # The raw bit is still visible.
    assert reader.pages[0].extract_text() == SOURCE_TEXT

    writer = PdfWriter(clone_from=reader, enforce_permissions=False)
    writer.add_page(reader.pages[0])
    assert len(writer.pages) == 2


def test_writer_enforcement_can_be_disabled_independently(tmp_path: Path) -> None:
    reader = open_as_user(create_permission_pdf(tmp_path, Permissions.PRINT))
    with pytest.raises(PdfPermissionError):
        reader.pages[0].extract_text()

    writer = PdfWriter(clone_from=reader, enforce_permissions=False)
    writer.add_page(reader.pages[0])
    assert len(writer.pages) == 2


@pytest.mark.skipif(not HAS_AES, reason="No AES implementation available")
@pytest.mark.parametrize("algorithm", ["AES-128", "AES-256"])
def test_permission_enforcement_for_aes_encrypted_documents(tmp_path: Path, algorithm: str) -> None:
    path = create_permission_pdf(tmp_path, Permissions.PRINT | Permissions.MODIFY, algorithm=algorithm)
    reader = open_as_user(path)

    assert reader.can_print is True
    assert reader.can_modify is True
    assert reader.can_copy is False
    with pytest.raises(PdfPermissionError):
        reader.pages[0].extract_text()

    writer = PdfWriter(clone_from=reader)
    writer.add_page(reader.pages[0])


def test_form_fill_permission_guard(tmp_path: Path) -> None:
    writer = PdfWriter(clone_from=FORM_PDF)
    writer.encrypt(
        USER_PASSWORD,
        OWNER_PASSWORD,
        permissions_flag=Permissions.FILL_FORM_FIELDS,
        algorithm="RC4-128",
    )
    path = tmp_path / "form-fill-permissions.pdf"
    writer.write(path)

    reader = open_as_user(path)
    assert reader.can_modify is True
    secured_writer = PdfWriter(clone_from=reader)
    secured_writer.update_page_form_field_values(secured_writer.pages[0], {"test": "value"})

    denied_path = create_permission_pdf(tmp_path, Permissions.PRINT, source=FORM_PDF)
    denied_reader = open_as_user(denied_path)
    denied_writer = PdfWriter(clone_from=denied_reader)
    with pytest.raises(PdfPermissionError, match="form field"):
        denied_writer.update_page_form_field_values(denied_writer.pages[0], {"test": "value"})
