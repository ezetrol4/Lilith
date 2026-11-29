"""Lilith sistem kontrolleri (V1.1 R5)."""
from django.conf import settings
from django.core.checks import Tags, Warning, register

from ZafiyetTaramasi.security_defaults import SECRET_KEY_PLACEHOLDER_IGNORED


@register(Tags.security)
def secret_key_placeholder_check(app_configs, **kwargs):
    """Yayımlanmış örnek SECRET_KEY yok sayıldıysa görünür uyarı (her `check`/`runserver`)."""
    if getattr(settings, "LILITH_SECRET_KEY_SOURCE", None) != SECRET_KEY_PLACEHOLDER_IGNORED:
        return []
    return [Warning(
        "DJANGO_SECRET_KEY yayımlanmış bir örnek değer; kullanılmadı, bunun yerine süreç başına "
        "rastgele bir anahtar üretildi (oturumlar yeniden başlatmada düşer).",
        hint='Yeni bir anahtar üretin: python -c "import secrets; print(secrets.token_urlsafe(50))"',
        id="lilith.W001",
    )]
