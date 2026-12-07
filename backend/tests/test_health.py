import unittest

from app.config import Settings
from app.api.router import build_router
from app.api.v1.health import health
from app.api.v1.health import router as health_router
from app.api.v1.routes import router as version_router


class HealthTests(unittest.TestCase):
    def setUp(self):
        self.router = build_router("/api/v1")

    def test_health_route_is_mounted_and_minimal(self):
        route = next(route for route in health_router.routes if getattr(route, "path", None) == "/health")
        self.assertIn("GET", route.methods)
        self.assertEqual(health(), {"status": "ok"})

    def test_versioned_router_is_mounted(self):
        self.assertEqual(self.router.routes[1].include_context.prefix, "/api/v1")
        route = next(route for route in version_router.routes if getattr(route, "path", None) == "/")
        self.assertIn("GET", route.methods)
        self.assertEqual(route.endpoint()["status"], "skeleton")

    def test_api_prefix_comes_from_configuration(self):
        app_router = build_router("/custom/v1")
        self.assertEqual(app_router.routes[1].include_context.prefix, "/custom/v1")
