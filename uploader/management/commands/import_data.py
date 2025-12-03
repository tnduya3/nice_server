import os
import csv
from datetime import datetime
from django.core.management.base import BaseCommand
from uploader.models import C2Server, MalwareHash


class Command(BaseCommand):
    help = 'Import C2 servers and malware hashes from hash&ip folder'

    def handle(self, *args, **options):
        base_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))), 'hash&ip')
        self.stdout.write(f'Base path: {base_path}')

        # Import C2 servers
        ip_path = os.path.join(base_path, 'IP')
        self.stdout.write(f'IP path: {ip_path}')
        if os.path.exists(ip_path):
            self.stdout.write('IP path exists')
            for filename in os.listdir(ip_path):
                if filename.endswith('.csv'):
                    filepath = os.path.join(ip_path, filename)
                    self.stdout.write(f'Processing {filepath}')
                    with open(filepath, 'r') as f:
                        reader = csv.DictReader(f)
                        count = 0
                        for row in reader:
                            try:
                                scan_time = datetime.strptime(row['Scan Time'], '%Y-%m-%d %H:%M:%S')
                                C2Server.objects.get_or_create(
                                    ip_address=row['IP'],
                                    defaults={
                                        'target_c2': row['Target C2'],
                                        'open_ports': row['OpenPorts'],
                                        'score': row['Score(Inbound/Outbound)'],
                                        'country': row['Country'],
                                        'scan_time': scan_time,
                                    }
                                )
                                count += 1
                            except Exception as e:
                                self.stdout.write(self.style.WARNING(f'Error importing IP {row["IP"]}: {e}'))
                        self.stdout.write(f'Imported {count} IPs from {filename}')
            self.stdout.write(self.style.SUCCESS('Imported C2 servers'))

        # Import malware hashes
        sha256_path = os.path.join(base_path, 'SHA256')
        self.stdout.write(f'SHA256 path: {sha256_path}')
        if os.path.exists(sha256_path):
            self.stdout.write('SHA256 path exists')
            for filename in os.listdir(sha256_path):
                if filename.endswith('.txt'):
                    filepath = os.path.join(sha256_path, filename)
                    self.stdout.write(f'Processing {filepath}')
                    with open(filepath, 'r') as f:
                        count = 0
                        for line in f:
                            hash_value = line.strip()
                            if hash_value:
                                try:
                                    MalwareHash.objects.get_or_create(sha256=hash_value)
                                    count += 1
                                except Exception as e:
                                    self.stdout.write(self.style.WARNING(f'Error importing hash {hash_value}: {e}'))
                        self.stdout.write(f'Imported {count} hashes from {filename}')
            self.stdout.write(self.style.SUCCESS('Imported malware hashes'))