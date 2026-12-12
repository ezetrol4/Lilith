import os
from pathlib import Path
from dotenv import load_dotenv

from ZafiyetTaramasi.security_defaults import (
    allowed_hosts_from_env, debug_from_env, secret_key_from_env,
)

BASE_DIR = Path(__file__).resolve().parent.parent

# Load .env from the repository root (one level above BASE_DIR: ./.env)
load_dotenv(BASE_DIR.parent / '.env')

# Güvenli varsayılanlar (V1.1 R5, CLAUDE.md §4): ortam değişkenleri yoksa DEBUG kapalı,
# Host yalnızca loopback, SECRET_KEY süreç başına rastgele. DEBUG yalnızca açık
# DJANGO_DEBUG=True ile açılır ve Host kısıtını gevşetmez (joker yok).
SECRET_KEY, LILITH_SECRET_KEY_SOURCE = secret_key_from_env(os.environ.get('DJANGO_SECRET_KEY'))

DEBUG = debug_from_env(os.environ.get('DJANGO_DEBUG'))

ALLOWED_HOSTS = allowed_hosts_from_env(os.environ.get('DJANGO_ALLOWED_HOSTS'))

# Lilith doğrudan istemciye hizmet verir; ters proxy'nin X-Forwarded-Host / -Port /
# -Proto başlıklarına güvenilmez (saldırgan kontrollü Host ALLOWED_HOSTS'u atlatamaz).
# CORS başlığı üretilmez (corsheaders yok) — tarama sonuçları çapraz origin okunamaz.
USE_X_FORWARDED_HOST = False
USE_X_FORWARDED_PORT = False
SECURE_PROXY_SSL_HEADER = None


INSTALLED_APPS = [
    'Tarama',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'ZafiyetTaramasi.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [
            BASE_DIR.parent / 'templates',
        ],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'ZafiyetTaramasi.wsgi.application'

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'tr-tr'
TIME_ZONE = 'Europe/Istanbul'
USE_I18N = True
USE_TZ = True

STATIC_URL = 'static/'
STATICFILES_DIRS = [
    BASE_DIR.parent / 'static',
]

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
