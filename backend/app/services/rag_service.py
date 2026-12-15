"""Retrieval-Augmented Generation knowledge service backed by ChromaDB.

Pipeline: text extraction (PDF/TXT/MD) -> heading-aware chunking -> embeddings
(Ollama ``nomic-embed-text``; falls back to Chroma's built-in ONNX MiniLM model when
Ollama is unavailable) -> ChromaDB persistent vector store -> semantic search with
source references (document, section, page, chunk).
"""
from __future__ import annotations

import hashlib
import io
import logging
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import chromadb
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import KnowledgeDocument, MITRETechnique
from app.services.llm_service import OllamaClient
from app.services.settings_service import get_config

log = logging.getLogger(__name__)
_lock = threading.Lock()
_client: chromadb.api.ClientAPI | None = None

MITRE_KB_TACTICS = {"Credential Access", "Initial Access", "Lateral Movement"}
MITRE_KB_EXTRA = {"T1078", "T1078.001", "T1078.002", "T1078.003", "T1078.004", "T1133", "T1021", "T1021.004",
                  "T1098", "T1098.004", "T1556", "T1110"}


def chroma() -> chromadb.api.ClientAPI:
    global _client
    if _client is None:
        from chromadb.config import Settings as ChromaSettings
        _client = chromadb.PersistentClient(path=str(get_settings().chroma_dir),
                                            settings=ChromaSettings(anonymized_telemetry=False))
    return _client


# ---------------------------------------------------------------- embeddings
class Embedder:
    def __init__(self, cfg: dict[str, Any]) -> None:
        self.ollama = OllamaClient.from_config(cfg)
        self._fallback = None
        h = self.ollama.health()
        self.use_ollama = h.get("status") == "connected" and h.get("embed_model_available")
        self.name = f"ollama:{self.ollama.embed_model}" if self.use_ollama else "chroma:all-MiniLM-L6-v2"

    @property
    def collection_name(self) -> str:
        return "kb_" + re.sub(r"[^a-zA-Z0-9]+", "_", self.name).strip("_").lower()

    def _fb(self):
        if self._fallback is None:
            from chromadb.utils.embedding_functions import DefaultEmbeddingFunction
            self._fallback = DefaultEmbeddingFunction()
        return self._fallback

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if self.use_ollama:
            out: list[list[float]] = []
            for i in range(0, len(texts), 32):
                out.extend(self.ollama.embed([f"search_document: {t}" for t in texts[i:i + 32]]))
            return out
        return [list(map(float, v)) for v in self._fb()(texts)]

    def embed_query(self, text: str) -> list[float]:
        if self.use_ollama:
            return self.ollama.embed([f"search_query: {text}"])[0]
        return list(map(float, self._fb()([text])[0]))


def collection(embedder: Embedder):
    return chroma().get_or_create_collection(embedder.collection_name, metadata={"hnsw:space": "cosine",
                                                                                 "embedder": embedder.name})


# ---------------------------------------------------------------- extraction & chunking
def extract_text(data: bytes, doc_type: str) -> list[tuple[int | None, str]]:
    """Return a list of (page_number, text) segments."""
    if doc_type == "pdf":
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(data))
        return [(i + 1, p.extract_text() or "") for i, p in enumerate(reader.pages)]
    return [(None, data.decode("utf-8", errors="replace"))]


HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")


def chunk_segments(segments: list[tuple[int | None, str]], size: int = 1100, overlap: int = 180) -> list[dict[str, Any]]:
    chunks: list[dict[str, Any]] = []
    for page, text in segments:
        section = ""
        buf = ""
        paragraphs = re.split(r"\n\s*\n", text)

        def flush(buf: str, section: str) -> None:
            b = buf.strip()
            if len(b) > 40:
                chunks.append({"text": b, "page": page, "section": section})

        for para in paragraphs:
            para = para.strip()
            if not para:
                continue
            first = para.splitlines()[0]
            m = HEADING_RE.match(first)
            if m:
                flush(buf, section)
                buf = ""
                section = m.group(2).strip()
            if len(buf) + len(para) + 2 > size and buf:
                flush(buf, section)
                buf = buf[-overlap:] if overlap else ""
                if " " in buf:
                    buf = buf[buf.index(" ") + 1:]
            if len(para) > size:
                for i in range(0, len(para), size - overlap):
                    flush(para[i:i + size], section)
                buf = ""
            else:
                buf = f"{buf}\n\n{para}" if buf else para
        flush(buf, section)
    for i, c in enumerate(chunks):
        c["chunk_index"] = i
    return chunks


# ---------------------------------------------------------------- indexing
def register_document(db: Session, *, title: str, filename: str, data: bytes, doc_type: str,
                      category: str, source: str, uploaded_by_id=None) -> tuple[KnowledgeDocument, bool]:
    sha = hashlib.sha256(data).hexdigest()
    existing = db.query(KnowledgeDocument).filter_by(sha256=sha).first()
    if existing:
        return existing, False
    s = get_settings()
    path = s.upload_dir / f"{sha[:16]}_{re.sub(r'[^A-Za-z0-9._-]', '_', filename)}"
    path.write_bytes(data)
    doc = KnowledgeDocument(title=title, filename=filename, doc_type=doc_type, category=category, source=source,
                            status="pending", size_bytes=len(data), sha256=sha, storage_path=str(path),
                            uploaded_by_id=uploaded_by_id)
    db.add(doc)
    db.commit()
    return doc, True


def _mitre_chunks(db: Session) -> list[dict[str, Any]]:
    chunks = []
    q = db.query(MITRETechnique).filter(MITRETechnique.deprecated.is_(False)).order_by(MITRETechnique.technique_id)
    for t in q:
        if not (set(t.tactics) & MITRE_KB_TACTICS or t.technique_id in MITRE_KB_EXTRA):
            continue
        body = f"{t.technique_id} {t.name}\nTactics: {', '.join(t.tactics)}\nPlatforms: {', '.join(t.platforms)}\n\n{t.description}"
        if t.detection:
            body += f"\n\nDetection: {t.detection}"
        chunks.append({"text": body[:3000], "page": None, "section": f"{t.technique_id} {t.name}", "url": t.url})
    for i, c in enumerate(chunks):
        c["chunk_index"] = i
    return chunks


def _document_bytes(doc: KnowledgeDocument) -> bytes:
    """Read a document's source file. Built-in documents fall back to the knowledge_base
    folder (the stored path may come from another host, e.g. local dev vs. Docker)."""
    if doc.storage_path and Path(doc.storage_path).exists():
        return Path(doc.storage_path).read_bytes()
    if doc.source == "builtin":
        for path in Path(get_settings().knowledge_base_dir).rglob(doc.filename):
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() == doc.sha256:
                return data
    raise FileNotFoundError(f"Source file for '{doc.filename}' is not available on this server; re-upload it")


def has_vectors(doc: KnowledgeDocument, embedder: Embedder) -> bool:
    try:
        return bool(collection(embedder).get(where={"document_id": str(doc.id)}, limit=1)["ids"])
    except Exception:
        return False


def index_document(db: Session, doc_id) -> KnowledgeDocument:
    doc = db.get(KnowledgeDocument, doc_id)
    if doc is None:
        raise ValueError("Document not found")
    doc.status, doc.error = "indexing", None
    db.commit()
    try:
        embedder = Embedder(get_config(db))
        if doc.source == "mitre":
            chunks = _mitre_chunks(db)
        else:
            chunks = chunk_segments(extract_text(_document_bytes(doc), doc.doc_type))
        if not chunks:
            raise ValueError("No extractable text found in document")
        with _lock:
            col = collection(embedder)
            col.delete(where={"document_id": str(doc.id)})
            for i in range(0, len(chunks), 64):
                batch = chunks[i:i + 64]
                col.add(
                    ids=[f"{doc.id}:{c['chunk_index']}" for c in batch],
                    documents=[c["text"] for c in batch],
                    embeddings=embedder.embed_documents([c["text"] for c in batch]),
                    metadatas=[{
                        "document_id": str(doc.id), "title": doc.title, "category": doc.category,
                        "source": doc.source, "filename": doc.filename, "chunk_index": c["chunk_index"],
                        "section": c.get("section") or "", "page": c.get("page") or 0, "url": c.get("url") or "",
                    } for c in batch],
                )
        doc.status, doc.chunk_count = "indexed", len(chunks)
        doc.embedding_model = embedder.name
        doc.indexed_at = datetime.now(timezone.utc)
    except Exception as exc:
        log.exception("Indexing failed for %s", doc.filename)
        doc.status, doc.error = "failed", str(exc)[:1000]
    db.commit()
    return doc


def delete_document_vectors(doc: KnowledgeDocument) -> None:
    with _lock:
        for col in chroma().list_collections():
            name = col if isinstance(col, str) else col.name
            chroma().get_collection(name).delete(where={"document_id": str(doc.id)})


def search(db: Session, query: str, k: int = 5, category: str | None = None,
           embedder: Embedder | None = None) -> list[dict[str, Any]]:
    if not query.strip():
        return []
    embedder = embedder or Embedder(get_config(db))
    col = collection(embedder)
    if col.count() == 0:
        return []
    where = {"category": category} if category else None
    res = col.query(query_embeddings=[embedder.embed_query(query)], n_results=min(k, col.count()), where=where)
    out = []
    for i, cid in enumerate(res["ids"][0]):
        meta = res["metadatas"][0][i]
        dist = res["distances"][0][i]
        out.append({
            "chunk_id": cid,
            "document_id": meta.get("document_id"),
            "title": meta.get("title"),
            "filename": meta.get("filename"),
            "category": meta.get("category"),
            "source": meta.get("source"),
            "section": meta.get("section") or None,
            "page": meta.get("page") or None,
            "url": meta.get("url") or None,
            "chunk_index": meta.get("chunk_index"),
            "score": round(1 - float(dist), 4),
            "text": res["documents"][0][i],
            "embedder": embedder.name,
        })
    return out


def stats(db: Session) -> dict[str, Any]:
    cols = []
    for col in chroma().list_collections():
        name = col if isinstance(col, str) else col.name
        cols.append({"name": name, "chunks": chroma().get_collection(name).count()})
    docs = db.query(KnowledgeDocument).all()
    return {
        "documents": len(docs),
        "indexed": sum(1 for d in docs if d.status == "indexed"),
        "failed": sum(1 for d in docs if d.status == "failed"),
        "chunks": sum(d.chunk_count for d in docs if d.status == "indexed"),
        "collections": cols,
    }


# ---------------------------------------------------------------- bootstrap
CATEGORY_DIRS = {"playbooks": "playbook", "guides": "investigation_guide", "threat_reports": "threat_report",
                 "mitre": "mitre"}


def bootstrap_knowledge_base(db: Session) -> dict[str, Any]:
    """Register + index the built-in knowledge base folder and the MITRE ATT&CK corpus."""
    s = get_settings()
    registered = 0
    base = Path(s.knowledge_base_dir)
    if base.exists():
        for path in sorted(base.rglob("*")):
            if path.suffix.lower() not in (".md", ".txt", ".pdf") or not path.is_file():
                continue
            category = CATEGORY_DIRS.get(path.parent.name, "general")
            title = path.stem.replace("_", " ").title()
            if path.suffix.lower() == ".md":
                first = path.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
                if first and first[0].startswith("# "):
                    title = first[0][2:].strip()
            doc, created = register_document(db, title=title, filename=path.name, data=path.read_bytes(),
                                             doc_type=path.suffix.lower().lstrip("."), category=category,
                                             source="builtin")
            registered += int(created)
    if db.query(MITRETechnique).count() and not db.query(KnowledgeDocument).filter_by(source="mitre").first():
        marker = f"mitre-attack-enterprise-{db.query(MITRETechnique).count()}".encode()
        register_document(db, title="MITRE ATT&CK Enterprise – Credential Access, Initial Access & Lateral Movement",
                          filename="enterprise-attack.json", data=marker, doc_type="stix", category="mitre",
                          source="mitre")
        registered += 1
    embedder = Embedder(get_config(db))
    current = embedder.name
    indexed = 0
    for doc in db.query(KnowledgeDocument).all():
        # Re-index when never indexed, indexed with another embedder, or the vectors are missing
        # from this server's vector store (e.g. a fresh Docker volume sharing the same database).
        if doc.status != "indexed" or doc.embedding_model != current or not has_vectors(doc, embedder):
            index_document(db, doc.id)
            indexed += 1
    return {"registered": registered, "indexed": indexed, "embedder": current}
