import sys
sys.path.insert(0, '.')

# Import the module directly by file path
import importlib.util
spec = importlib.util.spec_from_file_location("legal_splitter", "src/ai_legal_analyzer/ingestion/legal_splitter")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

print("Module attributes:")
for attr in dir(mod):
    if not attr.startswith('__'):
        print(f"  {attr}: {type(getattr(mod, attr))}")

# Try creating a splitter and running it
s = mod.LegalClauseSplitter()
t = "1.1 Definitions\n\n1.2 Term\nThe term is 1 year."
docs = s.create_documents([t])
print(f"\nNumber of docs: {len(docs)}")
if docs:
    d = docs[0]
    print(f"Type of docs[0]: {type(d)}")
    print(f"Has page_content: {hasattr(d, 'page_content')}")
    print(f"Has metadata: {hasattr(d, 'metadata')}")
    if hasattr(d, 'page_content'):
        print(f"page_content: {d.page_content}")
    if hasattr(d, 'metadata'):
        print(f"metadata: {d.metadata}")