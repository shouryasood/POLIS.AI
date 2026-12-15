"""Workflow graph for RAG + risk analysis pipeline."""

from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)


def create_workflow():
    """
    Create and return the RAG + risk analysis workflow.

    Returns:
        A workflow object with an `ainvoke` method that processes
        the state dict containing query, documents, risk_analysis, etc.
    """

    class SimpleWorkflow:
        """A simplified workflow that performs RAG and risk analysis."""

        def __init__(self):
            self.steps = [
                self._retrieve_documents,
                self._run_risk_analysis,
                self._generate_answer,
            ]

        async def ainvoke(self, state: Dict[str, Any]) -> Dict[str, Any]:
            """
        Execute the workflow on the given state.

        Args:
            state: Dict with keys: query, documents, risk_analysis, final_answer, overall_report.

        Returns:
            Updated state dict with results filled in.
        """
            logger.info("Starting workflow execution")
            result = state.copy()

            for step in self.steps:
                try:
                    result = await step(result)
                    logger.info(f"Step completed: {step.__name__}")
                except Exception as e:
                    logger.error(f"Step {step.__name__} failed: {e}")
                    result["overall_report"]["workflow_error"] = str(e)
                    break

            return result

        async def _retrieve_documents(self, state: Dict[str, Any]) -> Dict[str, Any]:
            """Retrieve relevant documents for the query."""
            from src.retrieval.vector_storage import VectorStoreManager

            query = state.get("query", "")
            documents = state.get("documents", [])

            # If no documents provided, search from vector store
            if not documents:
                vs = VectorStoreManager()
                retrieved = vs.similarity_search(query, k=5)
                documents = [doc["text"] for doc in retrieved]

            result = dict(state)
            result["documents"] = documents
            return result

        async def _run_risk_analysis(self, state: Dict[str, Any]) -> Dict[str, Any]:
            """Run risk analysis on the retrieved documents."""
            import json

            query = state.get("query", "")
            documents = state.get("documents", [])

            # Simple risk analysis: look for risk-related keywords
            risk_keywords = [
                "liability",
                "risk",
                "obligation",
                "penalty",
                "termination",
                "breach",
            ]

            risk_analysis = []
            for doc in documents:
                doc_risks = []
                lower_doc = doc.lower()
                for kw in risk_keywords:
                    if kw.lower() in lower_doc:
                        # Find context around the keyword
                        idx = lower_doc.find(kw.lower())
                        context_start = max(0, idx - 100)
                        context_end = min(len(doc), idx + 100)
                        context = doc[context_start:context_end]
                        doc_risks.append(
                            {
                                "keyword": kw,
                                "context": context,
                                "severity": "medium",  # default
                            }
                        )

                if doc_risks:
                    risk_analysis.append(
                        {"document_summary": doc[:200], "risks": doc_risks}
                    )

            result = dict(state)
            result["risk_analysis"] = risk_analysis
            return result

        async def _generate_answer(self, state: Dict[str, Any]) -> Dict[str, Any]:
            """Generate final answer based on query and documents."""
            query = state.get("query", "")
            documents = state.get("documents", [])
            risk_analysis = state.get("risk_analysis", [])

            # Build a simple answer from the documents
            if documents:
                # Use the most relevant parts
                answer_parts = []
                for doc in documents[:3]:  # Top 3 documents
                    # Truncate to reasonable length
                    answer_parts.append(doc[:500])

                answer = "Based on the analyzed documents: " + " ".join(
                    answer_parts
                )
            else:
                answer = "No relevant documents found to answer the query."

            # Add risk analysis summary
            if risk_analysis:
                answer += "\n\nRisk Analysis Summary:\n"
                for item in risk_analysis[:3]:
                    for risk in item.get("risks", [])[:2]:
                        answer += f"- {risk['keyword']}: {risk['context'][:100]}...\n"

            result = dict(state)
            result["final_answer"] = answer

            # Generate overall report
            overall_report = {
                "num_clauses_analyzed": len(risk_analysis),
                "query": query,
                "documents_analyzed": len(documents),
            }
            result["overall_report"] = overall_report

            return result

    return SimpleWorkflow()