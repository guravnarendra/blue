import io
import tempfile
import unittest
import zipfile
from app import create_app
import integrations as ext
from PIL import Image

BLOG = 'https://example.blogspot.com/2026/12/my-article.html'

class BlueHourSmokeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = create_app(data_dir=self.temp.name, admin_username='owner',
                              admin_password='Test-passphrase-2026!', secure_cookie=False)
        self.app.testing = True
        self.client = self.app.test_client()
        self.csrf = self.client.get('/api/session').get_json()['csrf']
        login = self.client.post('/api/login', json={'username':'owner','password':'Test-passphrase-2026!'},
                                 headers={'X-CSRF-Token':self.csrf})
        self.assertEqual(login.status_code, 200, login.get_data(as_text=True))
        self.csrf = self.client.get('/api/session').get_json()['csrf']
        self.headers = {'X-CSRF-Token':self.csrf}

    def test_dashboard_auth_csrf_and_overview(self):
        home = self.client.get('/')
        self.assertEqual(home.status_code, 200)
        self.assertIn(b'BlueHour', home.data)
        home.close()
        js = self.client.get('/static/dashboard.js')
        self.assertEqual(js.status_code, 200); js.close()
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get('/api/config').status_code, 401)
        cfg = self.client.get('/api/config')
        self.assertEqual(cfg.status_code, 200, cfg.get_data(as_text=True))
        data = cfg.get_json()
        self.assertNotIn('api_key', data.get('ai', {}))
        self.assertNotIn('app_password', data.get('bluesky', {}))
        self.assertEqual(self.client.get('/api/overview').status_code, 200)
        self.assertEqual(self.client.patch('/api/images/not-real', json={'enabled':False}).status_code, 403)

    def test_image_upload_gallery_thumbnail_and_toggle(self):
        image = io.BytesIO()
        Image.new('RGB',(48,32),(30,120,90)).save(image,format='PNG')
        response = self.client.post('/api/images', data={'files':(io.BytesIO(image.getvalue()),'garden.png')},
                                    headers=self.headers, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(response.get_json().get('added'), 1)
        listing = self.client.get('/api/images')
        self.assertEqual(listing.status_code, 200)
        items = listing.get_json().get('items', [])
        self.assertEqual(len(items), 1)
        image_id = items[0]['id']
        thumb = self.client.get(f'/api/images/{image_id}/thumb')
        self.assertEqual(thumb.status_code, 200); thumb.close()
        toggled = self.client.patch(f'/api/images/{image_id}', json={'enabled':False}, headers=self.headers)
        self.assertEqual(toggled.status_code, 200, toggled.get_data(as_text=True))
        self.assertFalse(toggled.get_json()['enabled'])

    def test_blog_url_dedup_and_upload_utilities(self):
        self.assertEqual(ext.normalize_blogger_url(BLOG), BLOG)
        self.assertEqual(ext.format_caption('A quiet garden 🌱', {'enabled':True,'url':BLOG,'placement':'end'}).count(BLOG), 1)
        self.assertEqual(ext.format_caption(BLOG+' repeated', {'enabled':True,'url':BLOG,'placement':'start'}).count(BLOG), 1)
        with self.assertRaises(ext.ServiceError): ext.validate_ai_endpoint('http://127.0.0.1:8000/v1')
        image = io.BytesIO(); Image.new('RGB',(32,24),(10,80,140)).save(image,format='PNG')
        normalized = ext.normalize_upload(image.getvalue())
        self.assertEqual((normalized['width'],normalized['height']),(32,24))
        self.assertTrue(normalized['data'].startswith(b'\xff\xd8'))
        archive = io.BytesIO()
        with zipfile.ZipFile(archive,'w') as z:
            z.writestr('nested/photo.png',image.getvalue())
            z.writestr('../flattened.png',image.getvalue())
        members = list(ext.expand_upload('photos.zip',archive.getvalue()))
        self.assertEqual({name for name,_ in members},{'photo.png','flattened.png'})
        self.assertTrue(all('/' not in name and '\\' not in name for name,_ in members))

if __name__ == '__main__': unittest.main()
