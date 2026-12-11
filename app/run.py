"""Start the local demonstration. The browser and API share one loopback origin."""
from backend.api import create_app
import uvicorn

if __name__ == "__main__":
    print("CivicInsight Cyber: open http://127.0.0.1:8000")
    uvicorn.run(create_app(), host="127.0.0.1", port=8000)
