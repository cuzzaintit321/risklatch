import os
import tempfile
import unittest
from unittest.mock import patch


class SessionTests(unittest.TestCase):
    def test_login_and_rotation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "SECRET_KEY":"unit-test-key", "ADMIN_PASSWORD":"unit-test-password", "DATA_DIR":tmp
        }):
            from app import app
            client = app.test_client()
            self.assertEqual(client.post('/login', data={'csrf':'!'}).status_code, 400)
            client.get('/login')
            with client.session_transaction() as session:
                token = session['csrf']
            self.assertEqual(client.post('/login', data={'csrf':token,'password':os.environ['ADMIN_PASSWORD']}).status_code, 302)
            response = client.get('/')
            self.assertEqual(response.status_code, 200)
            self.assertIn('no-store', response.headers['Cache-Control'])
            os.environ['ADMIN_PASSWORD'] = 'new-test-password'
            self.assertEqual(client.get('/').status_code, 302)
            client.get('/login')
            with client.session_transaction() as state:
                token = state['csrf']
            with patch("app.time") as clock:
                clock.time.return_value = 121
                for _ in range(15):
                    self.assertEqual(client.post('/login', data={'csrf':token, 'password':'wrong'}).status_code, 200)
                response = client.post('/login', data={'csrf':token, 'password':'wrong'})
                self.assertEqual(response.status_code, 429)
                self.assertEqual(response.headers['Retry-After'], '59')
                clock.time.return_value = 180
                self.assertEqual(client.post('/login', data={'csrf':token, 'password':'wrong'}).status_code, 200)
