"""Document loader for legal documents (PDF, DOCX, TXT)."""

import re
from pathlib import Path
from typing import Optional

try:
    import pypdf
except ImportError:
    pypdf = None

try:
    import docx
except ImportError:
    docx = None


class DocumentLoader:
    """Loads and extracts text from various document formats."""

    @staticmethod
    def load(content: bytes, filename: str) -> str:
        """
        Extract text from uploaded document content.

        Args:
            content: Raw bytes of the uploaded file.
            filename: Original filename including extension.

        Returns:
            Extracted text content as a string.

        Raises:
            ValueError: If the file format is unsupported or extraction fails.
        """
        ext = Path(filename).suffix.lower()

        if ext == ".pdf":
            return DocumentLoader._extract_pdf(content)
        elif ext == ".docx":
            return DocumentLoader._extract_docx(content)
        elif ext in {".txt", ".text"}:
            return DocumentLoader._extract_txt(content)
        else:
            raise ValueError(
                f"Unsupported file format: '{ext}'. "
                "Supported formats: PDF, DOCX, TXT"
            )

    @staticmethod
    def _extract_pdf(content: bytes) -> str:
        """Extract text from PDF content using pypdf."""
        if pypdf is None:
            raise ValueError("pypdf module not available for PDF extraction")

        try:
            import io

            pdf_file = io.BytesIO(content)
            reader = pypdf.PdfReader(pdf_file)
            text_parts = []

            for page in reader.pages:
                extracted = page.extract_text()
                if extracted:
                    text_parts.append(extracted)

            return "\n".join(text_parts).strip()
        except Exception as e:
            raise ValueError(f"PDF extraction failed: {str(e)}")

    @staticmethod
    def _extract_docx(content: bytes) -> str:
        """Extract text from DOCX content using python-docx."""
        if docx is None:
            raise ValueError("python-docx module not available for DOCX extraction")

        try:
            import io

            doc_file = io.BytesIO(content)
            doc = docx.Document(doc_file)
            text_parts = [para.text for para in doc.paragraphs if para.text.strip()]

            return "\n".join(text_parts).strip()
        except Exception as e:
            raise ValueError(f"DOCX extraction failed: {str(e)}")

    @staticmethod
    def _extract_txt(content: bytes) -> str:
        """Extract text from plain TXT content."""
        try:
            text = content.decode("utf-8")
            return text.strip()
        except UnicodeDecodeError:
            try:
                text = content.decode("latin-1")
                return text.strip()
            except Exception as e:
                raise ValueError(f"TXT extraction failed: {str(e)}")