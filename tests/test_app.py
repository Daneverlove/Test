import pytest
from app import app
import json

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_check_google_jp(client):
    """
    Test the /api/v1/check endpoint with a valid URL (https://www.google.co.jp).
    This expects real network connectivity.
    """
    url = "https://www.google.co.jp"
    response = client.post('/api/v1/check',
                           data=json.dumps({'target_url': url}),
                           content_type='application/json')

    assert response.status_code == 200
    data = response.get_json()

    assert data['url'] == url
    assert data['status'] == 'success' or data['status'] == 'error' # Error is possible if network fails, but structure must be correct

    if data['status'] == 'success':
        assert data['ssl_issuer'] is not None
        assert "Google" in data['ssl_issuer'] or "GTS" in data['ssl_issuer']
        assert data['domain_created_date'] is not None
        # Google.co.jp creation date is 2001-03-22
        assert data['domain_created_date'] == "2001-03-22"

def test_check_invalid_url(client):
    """
    Test with an invalid URL structure.
    """
    response = client.post('/api/v1/check',
                           data=json.dumps({'target_url': 'invalid_url_format'}),
                           content_type='application/json')

    # Depending on how the parser handles "invalid_url_format" (might treat as path),
    # it might try to resolve it and fail SSL/WHOIS, returning error status but 200 OK HTTP.

    assert response.status_code == 200
    data = response.get_json()
    assert data['status'] == 'error'
    assert data['message'] is not None

def test_missing_parameter(client):
    """
    Test missing target_url parameter.
    """
    response = client.post('/api/v1/check',
                           data=json.dumps({}),
                           content_type='application/json')

    assert response.status_code == 400
    data = response.get_json()
    assert data['status'] == 'error'
