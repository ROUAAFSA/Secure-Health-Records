"""Medical documents (lab PDFs, scans, images) stored in Amazon S3 (spec FR3).

 - Bucket csp-medical-docs-<account>: versioned, SSE-KMS with the clinic key, HTTPS only. Its bucket policy lets
   ONLY the app role (LabRole, reached through the EC2 instance profile, no access keys on disk) read or write
   objects. The cloud administrator gets Access Denied.
 - The app uploads with the KMS key ARN under patients/<patient id>/<random id>: no patient name in the S3 key.
 - Same rules as the notes: a doctor uploads and reads documents of ASSIGNED patients only, a patient reads only
   their own, an admin never reads medical content. Row-level failures answer 404 and are audited.
 - Files are checked by size, extension AND content (magic bytes). They are always served as downloads
   (Content-Disposition: attachment, plus the global nosniff header), so a file can never run as a web page.
 - The SHA-256 of the content is stored at upload and checked at every download (integrity).
"""
import hashlib
import logging
import re
import uuid
from datetime import datetime, timezone

from flask import Blueprint, Response, abort, current_app, flash, redirect, request, url_for
from flask_login import current_user
from werkzeug.utils import secure_filename

from . import audit
from .access import can_access_patient_data, doctor_has_patient, role_required

documents = Blueprint("documents", __name__)
log = logging.getLogger("shr.app")

DOC_MAX_BYTES = 5 * 1024 * 1024
DOC_ID_RE = re.compile(r"^[0-9a-f]{32}$")
# extension -> (magic bytes at the start of the file or None, MIME type)
ALLOWED = {
    ".pdf": (b"%PDF-", "application/pdf"),
    ".png": (b"\x89PNG\r\n\x1a\n", "image/png"),
    ".jpg": (b"\xff\xd8\xff", "image/jpeg"),
    ".jpeg": (b"\xff\xd8\xff", "image/jpeg"),
    ".txt": (None, "text/plain"),
}


class S3DocumentStore:
    """Documents in S3, encrypted with the clinic's KMS key. Credentials come from the EC2 instance role."""

    def __init__(self, bucket: str, kms_key_arn: str, region: str):
        import boto3   # imported here so the app (and its tests) run without boto3 when S3 is not configured
        self.bucket, self.kms_key_arn = bucket, kms_key_arn
        self.s3 = boto3.client("s3", region_name=region)

    def put(self, key: str, data: bytes, metadata: dict) -> None:
        self.s3.put_object(Bucket=self.bucket, Key=key, Body=data, Metadata=metadata,
                           ServerSideEncryption="aws:kms", SSEKMSKeyId=self.kms_key_arn,
                           ContentType="application/octet-stream")

    def list(self, prefix: str) -> list[dict]:
        out = []
        for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                head = self.s3.head_object(Bucket=self.bucket, Key=obj["Key"])
                out.append({"key": obj["Key"], "size": obj["Size"], "modified": obj["LastModified"],
                            "metadata": head.get("Metadata", {})})
        return out

    def get(self, key: str) -> tuple[bytes, dict] | None:
        try:
            obj = self.s3.get_object(Bucket=self.bucket, Key=key)
        except self.s3.exceptions.NoSuchKey:
            return None
        return obj["Body"].read(), obj.get("Metadata", {})


class MemoryDocumentStore:
    """In-memory store with the same interface (tests and local development without AWS)."""

    def __init__(self):
        self.objects: dict[str, tuple[bytes, dict, datetime]] = {}

    def put(self, key, data, metadata):
        self.objects[key] = (data, dict(metadata), datetime.now(timezone.utc))

    def list(self, prefix):
        return [{"key": k, "size": len(d), "modified": t, "metadata": m}
                for k, (d, m, t) in self.objects.items() if k.startswith(prefix)]

    def get(self, key):
        item = self.objects.get(key)
        return None if item is None else (item[0], item[1])


def init_documents(app) -> None:
    """Create the S3 store when DOCS_BUCKET and DOCS_KMS_KEY_ARN are set, and allow bigger bodies on the upload route only.
    Must be called BEFORE init_csrf: the CSRF check reads the form, which is when the size limit applies."""
    bucket, key_arn = app.config.get("DOCS_BUCKET"), app.config.get("DOCS_KMS_KEY_ARN")
    app.extensions["doc_store"] = S3DocumentStore(bucket, key_arn, app.config["AWS_REGION"]) if bucket and key_arn else None

    @app.before_request
    def _bigger_limit_for_uploads():
        if request.endpoint == "documents.upload":
            request.max_content_length = DOC_MAX_BYTES + 64 * 1024   # the rest of the app keeps 256 KB


def _store():
    return current_app.extensions.get("doc_store")


def _prefix(patient_id: int) -> str:
    return f"patients/{patient_id}/"


def list_documents(patient_id: int) -> list[dict] | None:
    """Documents of one patient, newest first (None when S3 storage is not configured). Caller checks access."""
    store = _store()
    if store is None:
        return None
    try:
        items = store.list(_prefix(patient_id))
    except Exception:
        log.exception("document list failed for patient %s", patient_id)
        return []
    docs = [{"id": i["key"].rsplit("/", 1)[-1], "name": i["metadata"].get("filename", "document"),
             "size_kb": max(1, round(i["size"] / 1024)), "modified": i["modified"]} for i in items]
    return sorted(docs, key=lambda d: d["modified"], reverse=True)


def _check_file(name: str, data: bytes) -> tuple[str, str] | str:
    """Return (extension, MIME type) for an accepted file, or an error message."""
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    if ext not in ALLOWED:
        return "Allowed file types: PDF, PNG, JPG, TXT."
    if not data:
        return "The file is empty."
    if len(data) > DOC_MAX_BYTES:
        return "The file is larger than 5 MB."
    magic, mime = ALLOWED[ext]
    if magic is not None and not data.startswith(magic):
        return "The file content does not match its extension."
    if magic is None:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return "Text files must be UTF-8."
        if b"\x00" in data:
            return "The file content does not match its extension."
    return ext, mime


@documents.post("/doctor/patients/<int:patient_id>/documents")
@role_required("doctor")
def upload(patient_id: int):
    """A doctor uploads a document for an ASSIGNED patient (encrypted in S3 with the clinic KMS key)."""
    back = redirect(url_for("records.doctor_patient", patient_id=patient_id))
    if not doctor_has_patient(current_user.id, patient_id):
        audit.log("access_denied", "denied", resource_type="patient", resource_id=patient_id, detail="document upload")
        abort(404)
    store = _store()
    if store is None:
        flash("Document storage is not configured on this server.")
        return back, 503
    f = request.files.get("document")
    if f is None or not f.filename:
        flash("Choose a file to upload.")
        return back
    data = f.read(DOC_MAX_BYTES + 1)
    name = secure_filename(f.filename)[:100] or "document"
    checked = _check_file(name, data)
    if isinstance(checked, str):
        audit.log("document_upload", "failure", resource_type="patient", resource_id=patient_id, detail=checked)
        flash(checked)
        return back
    ext, _mime = checked
    doc_id = uuid.uuid4().hex
    meta = {"filename": name, "sha256": hashlib.sha256(data).hexdigest(), "uploaded-by": str(current_user.id)}
    try:
        store.put(_prefix(patient_id) + doc_id, data, meta)
    except Exception:
        log.exception("document upload failed for patient %s", patient_id)
        audit.log("document_upload", "failure", resource_type="patient", resource_id=patient_id, detail="storage error")
        flash("The document could not be stored. Please try again later.")
        return back
    audit.log("document_upload", "success", resource_type="document", resource_id=doc_id,
              detail=f"patient={patient_id}; type={ext}; bytes={len(data)}")
    flash("Document uploaded (encrypted in S3 with the clinic KMS key).")
    return back


@documents.get("/documents/<int:patient_id>/<doc_id>")
@role_required("doctor", "patient")
def download(patient_id: int, doc_id: str):
    """Download a document if the viewer may access this patient's data. Integrity is checked first."""
    if not DOC_ID_RE.match(doc_id) or not can_access_patient_data(patient_id):
        audit.log("access_denied", "denied", resource_type="document", resource_id=doc_id[:40], detail="row-level check")
        abort(404)
    store = _store()
    if store is None:
        abort(404)
    item = store.get(_prefix(patient_id) + doc_id)
    if item is None:
        abort(404)
    data, meta = item
    if hashlib.sha256(data).hexdigest() != meta.get("sha256"):
        audit.log("integrity_failure", "failure", resource_type="document", resource_id=doc_id, detail="SHA-256 mismatch")
        flash("This document failed its integrity check and was not delivered. The incident was logged.")
        if current_user.role_name == "doctor":
            return redirect(url_for("records.doctor_patient", patient_id=patient_id))
        return redirect(url_for("records.patient_home"))
    name = meta.get("filename", "document")
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    mime = ALLOWED.get(ext, (None, "application/octet-stream"))[1]
    audit.log("document_download", "success", resource_type="document", resource_id=doc_id, detail=f"patient={patient_id}")
    resp = Response(data, mimetype=mime)
    resp.headers["Content-Disposition"] = f'attachment; filename="{name}"'
    return resp
