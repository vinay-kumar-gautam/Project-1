# Project-1
Phishing Link Scanner
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse

def check_phishing(url):
    try:
        parsed_url = urlparse(url)
        # Fix: If the URL is invalid, it shouldn't be "Phishing", it's just "Invalid"
        if not parsed_url.scheme or not parsed_url.netloc:
            print(">> Invalid URL format.")
            return False

        # Flag non-HTTPS sites as suspicious
        is_suspicious = False
        if parsed_url.scheme != 'https':
            print(">> Warning: Site does not use HTTPS.")
            is_suspicious = True

        # Request with a timeout to prevent hanging
        response = requests.get(url, timeout=5)
        soup = BeautifulSoup(response.text, 'html.parser')

        # Check for sensitive input fields (common phishing tactic)
        has_login_fields = soup.find('input', {'name': 'username'}) and soup.find('input', {'name': 'password'})
        
        if has_login_fields:
            print(">> Warning: Site contains login fields.")
            return True
            
        return is_suspicious

    except requests.exceptions.RequestException as e:
        print(f">> Could not connect to site: {e}")
        return False

# Main Execution
user_url = input("Enter URL (include http:// or https://): ")
if check_phishing(user_url):
    print("RESULT: Phishing URL Detected or Suspicious!")
else:
    print("RESULT: URL appears safe.")
