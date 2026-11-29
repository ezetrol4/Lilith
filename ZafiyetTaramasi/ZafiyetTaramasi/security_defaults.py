"""Güvenli Django varsayılanları (V1.1 R5).

Ortam değişkenleri yokken Lilith güvenli varsayılanlarla çalışır: DEBUG kapalı, Host
başlığı yalnızca açık loopback adlarıyla eşleşir, SECRET_KEY kod içinde sabit değildir.
Geliştirme modu yalnızca açık opt-in ile (`DJANGO_DEBUG=True`) açılır ve Host kısıtını
GEVŞETMEZ. Fonksiyonlar saftır (yalnızca verilen değeri okur); settings.py bunları
os.environ değerleriyle çağırır, testler doğrudan çağırır.
"""
import secrets

from django.core.exceptions import ImproperlyConfigured

# Django'nun DEBUG modundaki yerel varsayılanına (`localhost`, `127.0.0.1`, `[::1]`)
# eşdeğer, ancak DEBUG'dan bağımsız ve açık. Joker (`*`) veya alt alan joker'i (`.x`)
# yoktur — DNS rebinding ile gelen saldırgan Host başlığı 400 ile reddedilir.
DEFAULT_ALLOWED_HOSTS = ("localhost", "127.0.0.1", "[::1]")

# Herkese açık olarak yayımlanmış (repo geçmişi / eski .env.example) değerler gizli değildir.
KNOWN_PLACEHOLDER_SECRET_KEYS = frozenset({
    "django-insecure-dev-only-change-this-in-production",
    "buraya-guclu-bir-secret-key-yazin",
})


def debug_from_env(raw: str | None) -> bool:
    """Yalnızca açık `true` (büyük/küçük harf duyarsız) DEBUG'ı açar; yokluk/diğer → False."""
    return (raw or "").strip().lower() == "true"


def allowed_hosts_from_env(raw: str | None) -> list[str]:
    """Virgülle ayrılmış açık host adları; boş/yok → loopback varsayılanları.

    Joker girişler (`*` içeren veya `.` ile başlayan) yapılandırma hatasıdır: sessizce
    yok sayılmaz, uygulama başlamaz.
    """
    hosts = [h.strip() for h in (raw or "").split(",") if h.strip()]
    if not hosts:
        return list(DEFAULT_ALLOWED_HOSTS)
    for host in hosts:
        if "*" in host or host.startswith("."):
            raise ImproperlyConfigured(
                "DJANGO_ALLOWED_HOSTS joker host içeremez; host adlarını açıkça listeleyin."
            )
    return hosts


SECRET_KEY_FROM_ENV = "env"
SECRET_KEY_EPHEMERAL = "ephemeral"
SECRET_KEY_PLACEHOLDER_IGNORED = "placeholder-ignored"


def secret_key_from_env(raw: str | None) -> tuple[str, str]:
    """(SECRET_KEY, kaynak) döner. Yoksa süreç başına rastgele (kalıcı olmayan) anahtar.

    Yayımlanmış yer tutucu değer ASLA kullanılmaz: rastgele anahtarla değiştirilir ve kaynak
    `placeholder-ignored` olur — `Tarama.checks` bunu sistem kontrolü uyarısı (lilith.W001)
    olarak gösterir. Uygulama çökmez (yerel çalışma korunur), zayıf anahtar da kullanılmaz.
    Rastgele anahtar yerel tek kullanıcılı çalışma için güvenlidir; yeniden başlatmada
    oturumlar (admin girişi) geçersizleşir. Kalıcı oturum veya çok süreçli dağıtım için
    DJANGO_SECRET_KEY ayarlanmalıdır.
    """
    value = (raw or "").strip()
    if not value:
        return secrets.token_urlsafe(50), SECRET_KEY_EPHEMERAL
    if value in KNOWN_PLACEHOLDER_SECRET_KEYS:
        return secrets.token_urlsafe(50), SECRET_KEY_PLACEHOLDER_IGNORED
    return value, SECRET_KEY_FROM_ENV
