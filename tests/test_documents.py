"""Medical documents: upload/download rules, file checks, integrity, S3 not configured."""
import io

import pytest

from app.documents import MemoryDocumentStore

PDF = b"%PDF-1.4\n% FAKE lab result - demo only\n"


@pytest.fixture()
def store(app):
    s = MemoryDocumentStore()
    app.extensions["doc_store"] = s
    return s


def _upload(b, pid, content=PDF, name="lab.pdf"):
    return b.post(f"/doctor/patients/{pid}/documents", {"document": (io.BytesIO(content), name)},
                  token_from=f"/doctor/patients/{pid}", content_type="multipart/form-data")


def _doc_id(store):
    return next(iter(store.objects)).rsplit("/", 1)[-1]


def test_doctor_uploads_for_assigned_patient(browser, ids, store):
    b = browser(); b.login("dr_smith")
    assert _upload(b, ids["pat_omar"]).status_code == 302
    (key, (data, meta, _)), = store.objects.items()
    assert key.startswith(f"patients/{ids['pat_omar']}/") and "omar" not in key.lower()
    assert data == PDF and len(meta["sha256"]) == 64 and meta["filename"] == "lab.pdf"
    assert "lab.pdf" in b.get(f"/doctor/patients/{ids['pat_omar']}").get_data(as_text=True)


def test_doctor_cannot_upload_for_unassigned_patient(browser, ids, store):
    b = browser(); b.login("dr_smith")
    assert _upload(b, ids["pat_sara"]).status_code == 404
    assert not store.objects


def test_patient_and_admin_cannot_upload(browser, ids, store):
    for who, code in (("pat_omar", 403), ("admin1", 403)):
        b = browser(); b.login(who)
        r = b.post(f"/doctor/patients/{ids['pat_omar']}/documents", {"document": (io.BytesIO(PDF), "x.pdf")},
                   token_from="/dashboard", content_type="multipart/form-data")
        assert r.status_code == code
    assert not store.objects


@pytest.mark.parametrize("content,name", [
    (b"MZ\x90\x00 fake exe", "scan.pdf"),        # disguised executable
    (b"<script>alert(1)</script>", "x.html"),   # forbidden type
    (b"", "empty.pdf"),
])
def test_bad_files_refused(browser, ids, store, content, name):
    b = browser(); b.login("dr_smith")
    _upload(b, ids["pat_omar"], content, name)
    assert not store.objects


def test_too_big_refused(browser, ids, store):
    b = browser(); b.login("dr_smith")
    r = _upload(b, ids["pat_omar"], PDF + b"0" * (6 * 1024 * 1024))
    assert r.status_code == 413 and not store.objects


def test_download_rules(browser, ids, store):
    d = browser(); d.login("dr_smith"); _upload(d, ids["pat_omar"])
    url = f"/documents/{ids['pat_omar']}/{_doc_id(store)}"
    r = d.get(url)
    assert r.status_code == 200 and r.data == PDF and "attachment" in r.headers["Content-Disposition"]
    owner = browser(); owner.login("pat_omar")
    assert owner.get(url).status_code == 200
    assert "lab.pdf" in owner.get("/patient").get_data(as_text=True)
    other = browser(); other.login("pat_sara")
    assert other.get(url).status_code == 404                                   # IDOR
    assert other.get(f"/documents/{ids['pat_sara']}/{_doc_id(store)}").status_code == 404
    lee = browser(); lee.login("dr_lee")
    assert lee.get(url).status_code == 404                                     # not Omar's doctor
    admin = browser(); admin.login("admin1")
    assert admin.get(url).status_code == 403                                   # admin never reads medical content


def test_tampered_document_not_delivered(browser, ids, store):
    d = browser(); d.login("dr_smith"); _upload(d, ids["pat_omar"])
    key = next(iter(store.objects))
    data, meta, t = store.objects[key]
    store.objects[key] = (data + b"tampered", meta, t)
    r = d.get(f"/documents/{ids['pat_omar']}/{key.rsplit('/', 1)[-1]}")
    assert r.status_code == 302


def test_not_configured(app, browser, ids):
    app.extensions["doc_store"] = None
    b = browser(); b.login("dr_smith")
    assert "not configured" in b.get(f"/doctor/patients/{ids['pat_omar']}").get_data(as_text=True)
    assert _upload(b, ids["pat_omar"]).status_code == 503
