"""Legal clause splitter for breaking down legal documents into individual clauses."""


class ClauseDocument:
    """A document representing a single legal clause."""

    def __init__(self, page_content: str, metadata: dict):
        self.page_content = page_content
        self.metadata = metadata


class LegalClauseSplitter:
    """Splits legal document text into individual clauses with metadata."""

    def create_documents(
        self, texts: list, metadatas: list = None
    ) -> list:
        """
        Split legal texts into clause documents.

        Each clause is identified by markers like "1.1", "1.2" (numbered) or
        "ARTICLE I", "ARTICLE II" (article format). If no clause markers are found,
        the entire text is treated as a single "Intro" clause.

        Args:
            texts: List of text strings to split.
            metadatas: Optional list of metadata dicts, one per text.

        Returns:
            List of ClauseDocument objects with `page_content` and `metadata`.
        """
        if metadatas is None:
            metadatas = [{} for _ in texts]

        docs = []
        for text, metadata in zip(texts, metadatas):
            if not text or not text.strip():
                continue  # Skip empty texts

            clauses = self._split_text(text)
            for clause_info in clauses:
                clause_meta = dict(metadata)
                clause_meta["clause_id"] = clause_info["id"]
                clause_meta["clause_type"] = clause_info["type"]
                doc = ClauseDocument(
                    page_content=clause_info["text"], metadata=clause_meta
                )
                docs.append(doc)

        return docs

    def _split_text(self, text: str) -> list:
        """Split a single text into clause segments with identifiers."""
        text = text.strip()

        if not text:
            return []

        # Try numbered clause format: "1.1", "1.2", etc.
        numbered = self._split_numbered(text)
        if len(numbered) > 1:
            return numbered

        # Try article format: "ARTICLE I", "ARTICLE II"
        article = self._split_articles(text)
        if len(article) > 1:
            return article

        # Fallback: single "Intro" clause
        return [{"id": "Intro", "type": "intro", "text": text}]

    def _split_numbered(self, text: str) -> list:
        """Split text by numbered clause markers (e.g., '1.1', '1.2')."""
        import re

        # Find all numbered markers like "1.1", "2.3", etc.
        marker_pattern = re.compile(r"^(\d+\.\d+)\s", re.MULTILINE)
        markers = list(marker_pattern.finditer(text))

        if len(markers) < 2:
            return [{"id": "Intro", "type": "intro", "text": text}]

        clauses = []
        for i, marker in enumerate(markers):
            marker_text = marker.group(1)
            start = marker.end()
            # End position is start of next marker or end of text
            if i + 1 < len(markers):
                end = markers[i + 1].start()
            else:
                end = len(text)
            clause_text = text[start:end].strip()
            if clause_text:
                clauses.append({"id": marker_text, "type": "numbered", "text": clause_text})

        return clauses if clauses else [{"id": "Intro", "type": "intro", "text": text}]

    def _split_articles(self, text: str) -> list:
        """Split text by article markers (e.g., 'ARTICLE I', 'ARTICLE II')."""
        import re

        # Match "ARTICLE I", "ARTICLE II", possibly followed by colon
        marker_pattern = re.compile(r"^(ARTICLE\s+[A-Z]+)[:]?\s", re.MULTILINE)
        markers = list(marker_pattern.finditer(text))

        if len(markers) < 2:
            return [{"id": "Intro", "type": "intro", "text": text}]

        clauses = []
        for i, marker in enumerate(markers):
            marker_text = marker.group(1)
            start = marker.end()
            if i + 1 < len(markers):
                end = markers[i + 1].start()
            else:
                end = len(text)
            clause_text = text[start:end].strip()
            if clause_text:
                clauses.append({"id": marker_text, "type": "article", "text": clause_text})

        return clauses if clauses else [{"id": "Intro", "type": "intro", "text": text}]