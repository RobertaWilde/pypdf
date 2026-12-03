"""Permission-bit parsing and enforcement for encrypted PDF documents.

The PDF standard stores user-access permissions in the encryption dictionary's
``/P`` integer.  :class:`~pypdf.constants.UserAccessPermissions` decodes those
bits; this module applies them to the high-level operations implemented by
pypdf.

PDF permission flags are advisory in the specification: a viewer is expected to
enforce them while rendering and interacting with the document.  pypdf does not
render or print PDFs, but the guards here make its read/copy and
write/modification APIs honor the same policy when a document was opened with
the user password.  The owner password (or a writer creating a new encrypted
document) receives the full permission set.
"""

from __future__ import annotations

from typing import Any

from ._encryption import PasswordType
from .constants import UserAccessPermissions
from .errors import PdfPermissionError

PRINT_PERMISSION = UserAccessPermissions.PRINT
COPY_PERMISSION = UserAccessPermissions.EXTRACT
MODIFY_PERMISSION = UserAccessPermissions.MODIFY

# Bit 10 (512) is the accessibility/extraction bit.  It also permits extraction
# of text and graphics for assistive technology, so it is accepted by the copy
# guard in addition to the general copy bit (16).
COPY_PERMISSIONS = COPY_PERMISSION | UserAccessPermissions.EXTRACT_TEXT_AND_GRAPHICS

# General content modification plus the more specific editing rights.  Using a
# union keeps coarse ``MODIFY`` policies useful while still allowing documents
# that grant only the relevant fine-grained right.
MODIFY_PERMISSIONS = (
    MODIFY_PERMISSION
    | UserAccessPermissions.ADD_OR_MODIFY
    | UserAccessPermissions.FILL_FORM_FIELDS
    | UserAccessPermissions.ASSEMBLE_DOC
)
PAGE_MODIFY_PERMISSIONS = MODIFY_PERMISSION | UserAccessPermissions.ASSEMBLE_DOC
ANNOTATION_PERMISSIONS = UserAccessPermissions.ADD_OR_MODIFY | MODIFY_PERMISSION
FORM_PERMISSIONS = (
    UserAccessPermissions.FILL_FORM_FIELDS
    | UserAccessPermissions.ADD_OR_MODIFY
    | MODIFY_PERMISSION
)
ASSEMBLY_PERMISSIONS = UserAccessPermissions.ASSEMBLE_DOC | MODIFY_PERMISSION

OPERATION_PERMISSIONS: dict[str, UserAccessPermissions] = {
    "print": PRINT_PERMISSION,
    "copy": COPY_PERMISSIONS,
    "extract": COPY_PERMISSIONS,
    "modify": MODIFY_PERMISSIONS,
    "page_modify": PAGE_MODIFY_PERMISSIONS,
    "assemble": ASSEMBLY_PERMISSIONS,
    "annotate": ANNOTATION_PERMISSIONS,
    "fill_form": FORM_PERMISSIONS,
}


def parse_permissions(value: int | UserAccessPermissions) -> UserAccessPermissions:
    """Decode a raw ``/P`` value as a :class:`UserAccessPermissions` flag set."""
    if isinstance(value, UserAccessPermissions):
        return value
    return UserAccessPermissions(int(value) & 0xFFFFFFFF)


def permission_names(permissions: int | UserAccessPermissions | None) -> list[str]:
    """Return the names of the meaningful (non-reserved) set permission bits."""
    if permissions is None:
        return ["unrestricted"]
    flags = parse_permissions(permissions)
    names = [
        member.name
        for member in UserAccessPermissions.__members__.values()
        if member.name is not None
        and not (member.name.startswith("R") and member.name[1:].isdigit())
        and flags & member
    ]
    return names or ["none"]


def resolve_document_permissions(document: Any) -> UserAccessPermissions | None:
    """
    Resolve the permissions that apply to a document object.

    A writer cloned from a reader carries an explicit ``_permission_override``.
    For a reader, the password type recorded by the encryption handler decides
    whether the owner bypass applies.  ``None`` means that no permission policy
    applies (for example an unencrypted document or an encrypted document
    that has not yet been decrypted).
    """
    override = getattr(document, "_permission_override", None)
    if override is not None:
        return parse_permissions(override)

    encryption = getattr(document, "_encryption", None)
    if encryption is None:
        return None
    if not encryption.is_decrypted():
        return None
    if encryption._password_type == PasswordType.OWNER_PASSWORD:
        return UserAccessPermissions.all()
    return parse_permissions(encryption.permissions)


def document_allows_permission(
    document: Any, required: int | UserAccessPermissions
) -> bool:
    """Return whether ``document`` grants all bits in ``required`` as a union."""
    if not getattr(document, "_permissions_enforced", True):
        return True
    granted = resolve_document_permissions(document)
    if granted is None:
        return True
    return bool(granted & parse_permissions(required))


def ensure_document_permission(
    document: Any,
    required: int | UserAccessPermissions,
    operation: str = "operation",
) -> None:
    """Raise :class:`PdfPermissionError` if ``operation`` requires a denied bit."""
    if document_allows_permission(document, required):
        return

    required_flags = parse_permissions(required)
    granted = resolve_document_permissions(document)
    raise PdfPermissionError(
        f"Operation {operation!r} is denied by the PDF permission bits: "
        f"required one of {', '.join(permission_names(required_flags))}; "
        f"granted {', '.join(permission_names(granted))}."
    )


def ensure_operation_allowed(document: Any, operation: str) -> None:
    """Enforce one of the named high-level operations in :data:`OPERATION_PERMISSIONS`."""
    try:
        required = OPERATION_PERMISSIONS[operation]
    except KeyError as exc:
        raise ValueError(f"Unknown permission operation: {operation!r}") from exc
    ensure_document_permission(document, required, operation)


def has_print_permission(document: Any) -> bool:
    """Return whether printing is permitted for ``document``."""
    return document_allows_permission(document, PRINT_PERMISSION)


def has_copy_permission(document: Any) -> bool:
    """Return whether text/graphics copying or extraction is permitted."""
    return document_allows_permission(document, COPY_PERMISSIONS)


def has_modify_permission(document: Any) -> bool:
    """Return whether content, page, annotation, or form modification is permitted."""
    return document_allows_permission(document, MODIFY_PERMISSIONS)
