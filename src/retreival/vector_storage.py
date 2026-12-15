"""Vector store manager for document embeddings and similarity search."""

from typing import List, Dict, Any, Optional
from pathlib import Path


class VectorStoreManager:
    """Manages vector storage and retrieval for legal documents."""

    def __init__(self, persist_directory: Optional[str] = None):
        """
        Initialize the vector store manager.

        Args:
            persist_directory: Optional path to persist vector database.
                If not provided, uses in-memory storage.
        """
        self.persist_directory = persist_directory
        self._collection = None
        self._initialized = False

    def _ensure_initialized(self):
        """Lazy initialization of the vector store."""
        if not self._initialized:
            self._initialize()

    def _initialize(self):
        """Initialize the vector store ChromaDB collection."""
        try:
            import chromadb

            self._initialized = True

            client = chromadb.EphemeralClient() if not self.persist_directory else chromadb.PersistentClient(
                path=self.persist_directory
            )

            self._collection = client.get_or_create_collection(
                name="legal_documents"
            )
        except ImportError:
            raise ImportError(
                "chromadb module not available. "
                "Install it with: pip install chromadb"
            )

    def add_documents(
        self, documents: List[Dict[str, Any]], clear_existing: bool = False
    ) -> List[str]:
        """
        Add document chunks to the vector store.

        Args:
            documents: List of document dicts with 'page_content' and 'metadata'.
            clear_existing: If True, clear the collection before adding new docs.

        Returns:
            List of document IDs that were added.
        """
        self._ensure_initialized()

        if clear_existing:
            self._collection.delete(where={})
            # Generate new IDs since we cleared

        ids = []
        embeddings = []
        metadatas = []
        documents_texts = []

        for i, doc in enumerate(documents):
            text = doc.get("page_content", "")
            metadata = doc.get("metadata", {})

            # Extract or generate embedding-relevant data
            documents_texts.append(text)
            metadatas.append(metadata)

            # Generate a simple ID
            doc_id = metadata.get("source", f"doc_{i}_{id(doc)}")
            ids.append(str(doc_id))

        # Add to collection in batches
        batch_size = 100
        for i in range(0, len(documents_texts), batch_size):
            batch_texts = documents_texts[i : i + batch_size]
            batch_ids = ids[i : i + batch_size]
            batch_metadatas = metadatas[i : i + batch_size]

            self._collection.add(
                documents=batch_texts,
                metadatas=batch_metadatas,
                ids=batch_ids,
            )

        return ids

    def similarity_search(
        self, query: str, k: int = 4, filter_metadata: Optional[Dict] = None
    ) -> List[Dict[str, Any]]:
        """
        Search for similar documents to the query.

        Args:
            query: The search query text.
            k: Number of results to return.
            filter_metadata: Optional metadata filter for access control.

        Returns:
            List of result dicts with 'text' and 'metadata' keys.
        """
        self._ensure_initialized()

        try:
            results = self._collection.query(
                query_texts=[query], n_results=k, where=filter_metadata
            )

            output = []
            if results["documents"]:
                for i in range(len(results["documents"][0])):
                    output.append(
                        {
                            "text": results["documents"][0][i],
                            "metadata": results["metadatas"][0][i]
                            if results["metadatas"]
                            else {},
                            "distance": results["distances"][0][i]
                            if results["distances"]
                            else None,
                        }
                    )

            return output
        except Exception as e:
            raise RuntimeError(f"Vector search failed: {str(e)}")

    def get_collection_info(self) -> Dict[str, Any]:
        """Get information about the vector store collection."""
        self._ensure_initialized()

        count = self._collection.count() if self._collection else 0

        return {
            "collection_name": "legal_documents",
            "document_count": count,
            "persist_directory": self.persist_directory,
        }