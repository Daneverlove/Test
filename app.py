import ssl
import socket
import whois
from flask import Flask, request, jsonify
from urllib.parse import urlparse
import datetime

app = Flask(__name__)

def get_ssl_issuer(hostname):
    """
    Connects to port 443 of the hostname to retrieve the SSL certificate issuer.
    Returns the Organization Name or Common Name.
    """
    context = ssl.create_default_context()
    try:
        # Set a timeout for the connection
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                # cert['issuer'] is a tuple of tuples.
                # Example: ((('countryName', 'US'),), (('organizationName', 'DigiCert Inc'),), ...)
                issuer_info = {}
                for item in cert.get('issuer', ()):
                    for key, value in item:
                        issuer_info[key] = value

                # Prioritize Organization Name, then Common Name
                return issuer_info.get('organizationName') or issuer_info.get('commonName')
    except Exception as e:
        return None

def get_domain_creation_date(hostname):
    """
    Performs a WHOIS lookup to find the domain creation date.
    Returns date in YYYY-MM-DD format.
    """
    try:
        # python-whois lookup
        w = whois.whois(hostname)

        # 'creation_date' can be a list of dates, a single date, or string, or None
        c_date = w.creation_date

        if isinstance(c_date, list):
            # Often the first one is the creation date
            c_date = c_date[0]

        if isinstance(c_date, datetime.datetime):
            return c_date.strftime('%Y-%m-%d')
        elif isinstance(c_date, str):
            # Attempt to extract YYYY-MM-DD from string
            return c_date.split(' ')[0]

        return None
    except Exception as e:
        return None

@app.route('/api/v1/check', methods=['POST'])
def check_url():
    data = request.get_json()
    if not data or 'target_url' not in data:
        return jsonify({
            'url': None,
            'status': 'error',
            'message': 'Missing target_url parameter',
            'ssl_issuer': None,
            'domain_created_date': None
        }), 400

    target_url = data['target_url']
    hostname = None

    # URL Validation and Hostname Extraction
    try:
        parsed_url = urlparse(target_url)
        # Handle cases where scheme might be missing (e.g. "google.com")
        if not parsed_url.scheme:
             parsed_url = urlparse('https://' + target_url)

        hostname = parsed_url.netloc
        if not hostname:
             # Fallback if netloc is empty but path exists (rare with the fix above)
             hostname = parsed_url.path.split('/')[0]

        # Strip port if present
        if ':' in hostname:
            hostname = hostname.split(':')[0]

        if not hostname:
            raise ValueError("Could not determine hostname")

    except Exception as e:
        return jsonify({
            'url': target_url,
            'status': 'error',
            'message': f'Invalid URL: {str(e)}',
            'ssl_issuer': None,
            'domain_created_date': None
        }), 400

    ssl_issuer = get_ssl_issuer(hostname)
    domain_created_date = get_domain_creation_date(hostname)

    # Determine overall status
    status = 'success'
    message = None
    errors = []

    if not ssl_issuer:
        errors.append('Failed to retrieve SSL info')
    if not domain_created_date:
        errors.append('Failed to retrieve WHOIS info')

    if errors:
        status = 'error'
        message = '; '.join(errors)

    return jsonify({
        'url': target_url,
        'ssl_issuer': ssl_issuer,
        'domain_created_date': domain_created_date,
        'status': status,
        'message': message
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
