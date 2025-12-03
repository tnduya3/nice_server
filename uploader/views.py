import os
import hashlib
import requests
import re
from datetime import datetime

from django.conf import settings
from django.core.files.storage import FileSystemStorage
from django.http import JsonResponse, HttpResponseBadRequest
from django.views.decorators.csrf import csrf_exempt

from .models import UploadedFile
from .models import MalwareHash
from .models import C2Server


def _compute_sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()


def _extract_ips(content):
    # Regex for IPv4 addresses
    ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    text = content.decode('utf-8', errors='ignore')
    ips = re.findall(ip_pattern, text)
    # Filter valid IPs (basic check)
    valid_ips = []
    for ip in ips:
        ip = ip.strip()
        parts = ip.split('.')
        if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            valid_ips.append(ip)
    return list(set(valid_ips))  # Remove duplicates


@csrf_exempt
def upload_js(request):
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    fs = FileSystemStorage(location=settings.MEDIA_ROOT)

    # Check if URL is provided
    url = request.POST.get('url') or request.GET.get('url')
    if url:
        try:
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            content = response.content
            filename = request.POST.get('filename') or request.GET.get('filename') or f"upload_{int(datetime.utcnow().timestamp())}.js"
            saved_name = fs.get_available_name(filename)
            file_path = fs.path(saved_name)
            with open(file_path, 'wb') as out:
                out.write(content)
        except requests.RequestException as e:
            return JsonResponse({'error': f'Failed to download file: {str(e)}'}, status=400)
    elif 'file' in request.FILES:
        f = request.FILES['file']
        filename = f.name
        saved_name = fs.save(filename, f)
        file_path = fs.path(saved_name)
    else:
        # Accept raw body upload (e.g., curl --data-binary @file.js)
        body = request.body
        if not body:
            return HttpResponseBadRequest('No file or URL provided')
        filename = request.GET.get('filename') or f"upload_{int(datetime.utcnow().timestamp())}.js"
        # ensure unique
        saved_name = fs.get_available_name(filename)
        file_path = fs.path(saved_name)
        with open(file_path, 'wb') as out:
            out.write(body)

    sha256 = _compute_sha256(file_path)

    # Extract IPs from file content
    with open(file_path, 'rb') as f:
        content = f.read()
    extracted_ips = _extract_ips(content)

    # Check if hash exists in malware database
    from .models import MalwareHash
    is_malware = MalwareHash.objects.filter(sha256=sha256).exists()

    # Check if extracted IPs exists in C2 server database
    c2_ips = []
    if extracted_ips:
        c2_ips = list(C2Server.objects.filter(ip_address__in=extracted_ips).values_list('ip_address', flat=True))

    return JsonResponse({'filename': os.path.basename(file_path), 'sha256': sha256, 'is_malware': is_malware, 'extracted_ips': extracted_ips, 'c2_ips': c2_ips})

@csrf_exempt
def check_js(request):
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    # Get content from file or raw body
    if 'file' in request.FILES:
        content = request.FILES['file'].read()
    elif request.body:
        content = request.body
    else:
        return JsonResponse({'error': 'No file provided'}, status=400)

    # Compute SHA256
    h = hashlib.sha256()
    h.update(content)
    sha256 = h.hexdigest()

    # Extract IPs
    extracted_ips = _extract_ips(content)

    # Check if hash exists in malware database
    is_malware = MalwareHash.objects.filter(sha256=sha256).exists()
    
    # Check if extracted IPs exists in C2 server database
    c2_ips = []
    if extracted_ips:
        c2_ips = list(C2Server.objects.filter(ip_address__in=extracted_ips).values_list('ip_address', flat=True))

    return JsonResponse({'sha256': sha256, 'is_malware': is_malware, 'extracted_ips': extracted_ips, 'c2_ips': c2_ips})
