# POLIS.AI

POLIS.AI transforms static company policy documents into an intelligent, searchable governance layer. Features automated policy drafting, version drift detection, compliance auditing, and an AI Q&A assistant for teams.

## Progress Update (Development Status)

### Core Source Modules Created

| Module | Description |
|--------|-------------|
| `src/ingestion/ingestion_loader.py` | Document loader supporting PDF, DOCX, and TXT file formats |
| `src/ingestion/legal_splitter.py` | Legal clause splitter that identifies numbered (1.1, 1.2) and article (ARTICLE I, ARTICLE II) formats with metadata |
| `src/retreival/vector_storage.py` | Vector store manager using ChromaDB for document embeddings and similarity search |
| `src/workflows/workflow_graph.py` | RAG + risk analysis workflow pipeline |
| `src/utils/project_config.py` | Configuration management and Google API key validation |

### Test Results

All 5 unit tests in `tests/test_splitter.py` pass:
- `test_empty_text` - Empty text returns 0 clauses
- `test_intro_fallback` - Text without markers returns "Intro" clause
- `test_metadata_preserved` - Metadata properly preserved
- `test_split_articles` - Article format splitting works
- `test_split_numbered_clauses` - Numbered format splitting works

### Package Structure

- `src/ai_legal_analyzer/` - Package structure for test import compatibility
- `src/ai_legal_analyzer/ingestion/` - Ingestion subpackage

### Web Interface

The application runs as a FastAPI server:
- `main.py` - Primary FastAPI application (port 8000)
- `web_server.py` - Alternative FastAPI server (port 8001)

Endpoints:
- `GET /` - Serve main UI
- `POST /api/ingest` - Upload and process legal documents
- `POST /api/analyze` - Run RAG + risk analysis workflow
- `GET /api/health` - Health check

### Sample Documents

Place sample policy documents in `samples/` directory to test the full workflow:
- `sample_nda.txt` - NDA usage restrictions
- `sample_vendor_agreement.txt` - Liability and termination clauses
- `saas_contract.txt` - Full SaaS contract analysis

### Running the Application

```bash
# Install dependencies
pip install -r requirements.txt

# Start the server
python main.py

# Access the UI at http://localhost:8000
```

### Docker Support

A Dockerfile is included for containerized deployment. Updates to the Docker image will propagate changes to the source code modules.

### License

This project is licensed under the MIT License
