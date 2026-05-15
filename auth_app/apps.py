from django.apps import AppConfig
from django.conf import settings
import os

class AuthAppConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'auth_app'

    def ready(self):
        from .utils import setup_rsa_keys
        # We ensure keys are generated on app start
        # Wait, if RUN_MAIN is not set, we don't avoid double execution in runserver, but it's idempotent.
        setup_rsa_keys(settings.RSA_PRIVATE_KEY_PATH, settings.RSA_PUBLIC_KEY_PATH)
