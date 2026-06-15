import os
import base64
import requests
import json
import time

# Target folder to scan
TARGET_DIR = '/home/nasrallah/PFE-Smart-IDS-project/elementor-pro'
# Local ML API endpoint
API_URL = 'http://127.0.0.1:5000/analyze'

def scan_files():
    malicious_files = []
    scanned_count = 0
    print(f"Starting stabilized scan of {TARGET_DIR}...")
    
    # Iterate through all files recursively
    for root, _, files in os.walk(TARGET_DIR):
        for file in files:
            if file.endswith('.php'):
                file_path = os.path.join(root, file)
                scanned_count += 1
                
                try:
                    with open(file_path, 'rb') as f:
                        file_content = f.read()
                    
                    # Base64 encode file content
                    encoded_content = base64.b64encode(file_content).decode('utf-8')
                    
                    # Send to ML API
                    response = requests.post(
                        API_URL,
                        json={'file_content': encoded_content},
                        timeout=30
                    )
                    
                    if response.status_code == 200:
                        result = response.json()
                        if result['classification']['status'] == 'malicious':
                            malicious_files.append({
                                'path': file_path,
                                'confidence': result['classification']['confidence'],
                                'entropy': result['features']['max_window_entropy']
                            })
                            print(f"[!] MALICIOUS: {file_path} (Confidence: {result['classification']['confidence']})")
                    
                    # Small sleep to prevent API overload
                    if scanned_count % 10 == 0:
                        time.sleep(0.1)
                        
                except Exception as e:
                    print(f"[ERROR] Failed to scan {file_path}: {e}")
                    # If connection fails, wait a bit and continue
                    time.sleep(1)

    print("\nScan Complete.")
    print(f"Total files scanned: {scanned_count}")
    print(f"Malicious files found: {len(malicious_files)}")
    
    if malicious_files:
        print("\nList of malicious files:")
        for m in malicious_files:
            print(f"- {m['path']} (Confidence: {m['confidence']}, Max Window Entropy: {m['entropy']})")
    else:
        print("\nNo malicious files detected in Elementor Pro. (Blind Guard Cured!)")

if __name__ == "__main__":
    scan_files()
