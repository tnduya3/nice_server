from django.contrib import admin
from .models import UploadedFile
from .models import MalwareHash
from .models import C2Server

@admin.register(UploadedFile)
class UploadedFileAdmin(admin.ModelAdmin):
    list_display = ('filename', 'sha256', 'uploaded_at')
    
@admin.register(MalwareHash)
class MalwareHashAdmin(admin.ModelAdmin):
    list_display = ('sha256',)
    
@admin.register(C2Server)
class C2ServerAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'target_c2', 'open_ports', 'score', 'country', 'scan_time')
    
