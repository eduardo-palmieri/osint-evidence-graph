"""
RAG Folder Ingester
====================
Scans a folder (default: RAG_Ingest/) and ingests every supported file into
the RAG pipeline (Qdrant via RAGServiceV2, or JSONL fallback).

Supported formats:
  Text  : .txt  .md  .rst  .csv  .log  .json
  PDF   : .pdf
  Word  : .docx  .doc
  Excel : .xlsx  .xls
  Images: .jpg  .jpeg  .png  .gif  .webp  .tiff  .tif  .bmp  .avif
          .heic  .heif  .raw  .cr2  .nef  .arw  .dng
  Other : .html  .htm  .xml

Usage:
  python -m rag.folder_ingest
  python -m rag.folder_ingest --folder path/to/folder
  python -m rag.folder_ingest --folder RAG_Ingest --domain cybersecurity
  python -m rag.folder_ingest --dry-run          # show files without ingesting
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path
from typing import Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s — %(message)s")
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Extractors — each returns plain text or raises/returns "" on failure
# ---------------------------------------------------------------------------

def _extract_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace").strip()


def _extract_pdf(path: Path) -> str:
    # Try text-based extraction first (fast, no OCR needed)
    try:
        import pypdf
        reader = pypdf.PdfReader(str(path))
        pages = [page.extract_text() or "" for page in reader.pages]
        text = "\n\n".join(pages).strip()
        if len(text) >= 50:
            return text
        # Fall through to OCR if text extraction yielded nothing (scanned PDF)
        logger.info("  PDF has no extractable text — trying OCR: %s", path.name)
    except Exception as exc:
        logger.warning("PDF text extraction failed for %s: %s", path.name, exc)

    # OCR fallback: render each page as an image with PyMuPDF, then pytesseract
    try:
        import fitz  # pymupdf
        import pytesseract
        from PIL import Image
        import io

        # Windows: point pytesseract at the default install location
        import os
        tess_default = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
        if os.path.exists(tess_default):
            pytesseract.pytesseract.tesseract_cmd = tess_default

        doc = fitz.open(str(path))
        page_texts = []
        for page_num, page in enumerate(doc):
            # Render at 200 DPI for decent OCR quality
            mat = fitz.Matrix(200 / 72, 200 / 72)
            pix = page.get_pixmap(matrix=mat, colorspace=fitz.csRGB)
            img = Image.open(io.BytesIO(pix.tobytes("png")))
            ocr_text = pytesseract.image_to_string(img, lang="eng+por")
            if ocr_text.strip():
                page_texts.append(f"[Page {page_num + 1}]\n{ocr_text.strip()}")
        doc.close()
        return "\n\n".join(page_texts).strip()
    except Exception as exc:
        logger.warning("PDF OCR failed for %s: %s", path.name, exc)
        return ""


def _extract_docx(path: Path) -> str:
    try:
        import docx
        doc = docx.Document(str(path))
        paragraphs = [p.text for p in doc.paragraphs if p.text.strip()]
        # Also grab tables
        for table in doc.tables:
            for row in table.rows:
                cells = [c.text.strip() for c in row.cells if c.text.strip()]
                if cells:
                    paragraphs.append(" | ".join(cells))
        return "\n\n".join(paragraphs).strip()
    except Exception as exc:
        logger.warning("DOCX extraction failed for %s: %s", path.name, exc)
        return ""


def _extract_xlsx(path: Path) -> str:
    try:
        import openpyxl
        wb = openpyxl.load_workbook(str(path), read_only=True, data_only=True)
        sheets = []
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            rows = []
            for row in ws.iter_rows(values_only=True):
                cells = [str(c) for c in row if c is not None and str(c).strip()]
                if cells:
                    rows.append(" | ".join(cells))
            if rows:
                sheets.append(f"[Sheet: {sheet_name}]\n" + "\n".join(rows))
        return "\n\n".join(sheets).strip()
    except Exception as exc:
        logger.warning("XLSX extraction failed for %s: %s", path.name, exc)
        return ""


def _extract_xls(path: Path) -> str:
    try:
        import xlrd
        wb = xlrd.open_workbook(str(path))
        sheets = []
        for sheet in wb.sheets():
            rows = []
            for rx in range(sheet.nrows):
                cells = [str(sheet.cell_value(rx, cx)) for cx in range(sheet.ncols)
                         if str(sheet.cell_value(rx, cx)).strip()]
                if cells:
                    rows.append(" | ".join(cells))
            if rows:
                sheets.append(f"[Sheet: {sheet.name}]\n" + "\n".join(rows))
        return "\n\n".join(sheets).strip()
    except Exception as exc:
        logger.warning("XLS extraction failed for %s: %s", path.name, exc)
        return ""


def _extract_image_ocr(path: Path) -> str:
    """OCR an image file using pytesseract. Returns extracted text."""
    try:
        from PIL import Image
        import pytesseract
        import os as _os
        _tess = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
        if _os.path.exists(_tess):
            pytesseract.pytesseract.tesseract_cmd = _tess

        # HEIC/HEIF: register pillow plugin
        ext = path.suffix.lower()
        if ext in (".heic", ".heif"):
            try:
                import pillow_heif
                pillow_heif.register_heif_opener()
            except ImportError:
                logger.warning("pillow-heif not installed — skipping %s", path.name)
                return ""

        # RAW formats: use rawpy to decode then pass to PIL
        raw_exts = {".raw", ".cr2", ".nef", ".arw", ".dng", ".raf", ".orf", ".rw2"}
        if ext in raw_exts:
            try:
                import rawpy
                import numpy as np
                with rawpy.imread(str(path)) as raw:
                    rgb = raw.postprocess()
                img = Image.fromarray(rgb)
            except Exception as exc:
                logger.warning("RAW decode failed for %s: %s", path.name, exc)
                return ""
        else:
            img = Image.open(str(path))

        # Convert to RGB for consistent OCR
        if img.mode not in ("RGB", "L"):
            img = img.convert("RGB")

        text = pytesseract.image_to_string(img, lang="eng+por")
        return text.strip()
    except Exception as exc:
        logger.warning("OCR failed for %s: %s", path.name, exc)
        return ""


# ---------------------------------------------------------------------------
# Extension routing
# ---------------------------------------------------------------------------

_TEXT_EXTS = {".txt", ".md", ".rst", ".csv", ".log", ".json", ".html", ".htm", ".xml"}
_IMAGE_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".tiff", ".tif", ".bmp", ".avif",
    ".heic", ".heif",
    ".raw", ".cr2", ".nef", ".arw", ".dng", ".raf", ".orf", ".rw2",
}

def extract_text_from_file(path: Path) -> Optional[str]:
    ext = path.suffix.lower()
    if ext in _TEXT_EXTS:
        return _extract_text(path)
    if ext == ".pdf":
        return _extract_pdf(path)
    if ext in (".docx", ".doc"):
        return _extract_docx(path)
    if ext == ".xlsx":
        return _extract_xlsx(path)
    if ext == ".xls":
        return _extract_xls(path)
    if ext in _IMAGE_EXTS:
        return _extract_image_ocr(path)
    return None  # unsupported


def _all_supported_exts() -> set[str]:
    return _TEXT_EXTS | {".pdf", ".docx", ".doc", ".xlsx", ".xls"} | _IMAGE_EXTS


# ---------------------------------------------------------------------------
# Main ingestion logic
# ---------------------------------------------------------------------------

def ingest_folder(
    folder: str = "RAG_Ingest",
    domain: Optional[str] = None,
    dry_run: bool = False,
    recursive: bool = True,
    min_chars: int = 50,
) -> None:
    folder_path = Path(folder)
    if not folder_path.exists():
        logger.error("Folder not found: %s", folder_path.absolute())
        sys.exit(1)

    supported = _all_supported_exts()
    pattern = "**/*" if recursive else "*"
    files = [
        f for f in folder_path.glob(pattern)
        if f.is_file() and f.suffix.lower() in supported
    ]

    if not files:
        logger.info("No supported files found in %s", folder_path.absolute())
        return

    logger.info("Found %d file(s) in %s", len(files), folder_path.absolute())

    if dry_run:
        for f in files:
            print(f"  [dry-run] {f.relative_to(folder_path)}")
        return

    # Import RAG service
    try:
        from rag.pipeline import get_rag_service_v2
        svc = get_rag_service_v2()
        use_v2 = True
    except Exception:
        logger.warning("RAGServiceV2 unavailable — falling back to NativeRAGService")
        try:
            from osint_api.services.rag_singleton import get_rag
            svc = get_rag()
            use_v2 = False
        except Exception as exc:
            logger.error("Could not load any RAG service: %s", exc)
            sys.exit(1)

    ok_count = 0
    skip_count = 0
    fail_count = 0

    for file_path in files:
        rel = file_path.relative_to(folder_path)
        logger.info("Processing: %s", rel)

        text = extract_text_from_file(file_path)
        if text is None:
            logger.warning("  Unsupported (skipped): %s", rel)
            skip_count += 1
            continue

        if len(text) < min_chars:
            logger.warning("  Too short (%d chars, min %d) — skipped: %s", len(text), min_chars, rel)
            skip_count += 1
            continue

        try:
            meta: dict = {"filename": file_path.name, "filepath": str(rel)}
            if domain:
                meta["domain"] = domain

            if use_v2:
                result = svc.ingest_document(
                    content=text,
                    source=str(rel),
                    title=file_path.stem,
                    metadata=meta,
                )
                chunks = result.get("chunks_ingested", "?")
                logger.info("  Ingested %s chunks from %s", chunks, file_path.name)
            else:
                # NativeRAGService fallback
                svc.ingest_document(content=text, source=str(rel), title=file_path.stem)
                logger.info("  Ingested %s", file_path.name)

            ok_count += 1
        except Exception as exc:
            logger.error("  FAILED %s: %s", file_path.name, exc)
            fail_count += 1

    print(f"\n{'='*50}")
    print(f"Ingestion complete:")
    print(f"  Ingested : {ok_count}")
    print(f"  Skipped  : {skip_count}")
    print(f"  Failed   : {fail_count}")
    print(f"  Total    : {len(files)}")
    if hasattr(svc, 'document_count'):
        print(f"  RAG store total chunks: {svc.document_count()}")
    print(f"{'='*50}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Ingest a folder of files into the OSINT RAG pipeline."
    )
    parser.add_argument(
        "--folder", default="RAG_Ingest",
        help="Path to folder containing files to ingest (default: RAG_Ingest)"
    )
    parser.add_argument(
        "--domain", default=None,
        help="Optional domain tag (e.g. cybersecurity, finance, osint)"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="List files that would be ingested without actually ingesting"
    )
    parser.add_argument(
        "--no-recursive", action="store_true",
        help="Only scan top-level folder, not subfolders"
    )
    parser.add_argument(
        "--min-chars", type=int, default=50,
        help="Skip files with fewer than this many extracted characters (default: 50)"
    )
    args = parser.parse_args()

    ingest_folder(
        folder=args.folder,
        domain=args.domain,
        dry_run=args.dry_run,
        recursive=not args.no_recursive,
        min_chars=args.min_chars,
    )
