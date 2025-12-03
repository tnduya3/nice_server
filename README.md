# Simple Django uploader

This project implements a minimal Django server that accepts JavaScript files sent via `curl`, saves them to `media/`, computes the SHA-256 hash, and stores metadata in the database.

Endpoints
- `POST /upload_js/` — accepts either:
  - multipart/form-data with field `file` (example: `curl -F "file=@script.js" http://localhost:8000/upload_js/`)
  - raw body (example: `curl --data-binary @script.js -H "Content-Type: application/javascript" "http://localhost:8000/upload_js/?filename=script.js"`)
  - URL to download (example: `curl -X POST -d "url=https://example.com/script.js&filename=script.js" http://localhost:8000/upload_js/`)
- `POST /check_js/` — checks JS file against malware database without saving:
  - multipart/form-data with field `file` (example: `curl -F "file=@script.js" http://localhost:8000/check_js/`)
  - raw body (example: `curl --data-binary @script.js http://localhost:8000/check_js/`)

Response for /upload_js/
- JSON object: `{ "filename": "...", "sha256": "...", "is_malware": true/false, "extracted_ips": ["ip1", "ip2", ...], "c2_ips": ["ip1", ...] }`

Response for /check_js/
- JSON object: `{ "sha256": "...", "is_malware": true/false, "extracted_ips": ["ip1", "ip2", ...], "c2_ips": ["ip1", ...] }`

Database
- C2 Servers: Imported from `hash&ip/IP/*.csv` (558 records)
- Malware Hashes: Imported from `hash&ip/SHA256/*.txt` (343,097 records)
- Uploaded Files: Stored with metadata and malware check

Import Data
Run `python manage.py import_data` to populate C2 and malware databases from the `hash&ip` folder.

Quick start (assuming you have a Python virtualenv activated)

```bash
pip install -r requirements.txt
python manage.py makemigrations
python manage.py migrate
python manage.py runserver 0.0.0.0:8000
```

Then try one of the curl commands above to upload a `script.js` file.
