from django.apps import AppConfig


class TaramaConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'Tarama'

    def ready(self):
        from . import checks  # noqa: F401 — sistem kontrollerini kaydeder (R5)
