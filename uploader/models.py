from django.db import models


class UploadedFile(models.Model):
    filename = models.CharField(max_length=512)
    sha256 = models.CharField(max_length=64)
    path = models.CharField(max_length=1024)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.filename} ({self.sha256[:8]})"


class C2Server(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    target_c2 = models.CharField(max_length=100)
    open_ports = models.CharField(max_length=50)
    score = models.CharField(max_length=50)
    country = models.CharField(max_length=10)
    scan_time = models.DateTimeField()

    def __str__(self):
        return f"{self.ip_address} ({self.target_c2})"


class MalwareHash(models.Model):
    sha256 = models.CharField(max_length=64, unique=True)

    def __str__(self):
        return self.sha256
