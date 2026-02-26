# WxWidgets License Test Application

GUI приложение для тестирования лицензионной системы с использованием C SDK.

## Возможности

- ✅ **Активация лицензий**: визуальный интерфейс для активации license key
- ✅ **Валидация**: проверка статуса лицензии в реальном времени
- ✅ **Деактивация**: отключение лицензии с GUI подтверждением
- ✅ **Heartbeat**: мониторинг trust level и использования
- ✅ **Отображение сертификатов**: информация о fingerprint, expiry, trust level
- ✅ **Логирование**: детальный лог всех операций с временными метками

## Зависимости

```bash
# WxWidgets 3.2
sudo apt-get install libwxgtk3.2-dev wx-common

# C SDK зависимости (уже установлены)
# libcurl, libssl, libcrypto, libcjson, pthread
```

## Сборка

```bash
cd /var/www/secure/wxwidgets-test

# Проверить зависимости
make check-deps

# Собрать приложение
make

# Запустить
make run

# Или напрямую
./build/license_test_app
```

## Использование

### 1. Запуск приложения

```bash
./build/license_test_app
```

### 2. Ввод лицензии

- **API URL**: По умолчанию `https://your-domain.com` (уже настроено)
- **License Key**: Введите ваш лицензионный ключ
- **Machine ID**: Автоматически генерируется SDK

### 3. Тестирование потока активации

1. **Activate** → активирует лицензию и запрашивает сертификат
2. **Validate** → проверяет текущий статус лицензии
3. **Heartbeat** → отправляет heartbeat и обновляет trust level
4. **Deactivate** → деактивирует лицензию и ревокает сертификат

### 4. Мониторинг

- **Status**: Текущий статус операции (зелёный/красный/синий)
- **Certificate Information**:
    - Status: активен или нет
    - Fingerprint: SHA256 fingerprint сертификата
    - Expires: дата истечения
    - Trust Level: уровень доверия (обновляется через Heartbeat)
- **Activity Log**: Детальный лог всех операций

## Структура

```
wxwidgets-test/
├── LicenseTestApp.cpp    # Основное GUI приложение
├── Makefile              # Сборка проекта
├── README.md             # Эта документация
└── build/                # Собранное приложение (создаётся при make)
    ├── license_test_app  # Исполняемый файл
    └── obj/              # Объектные файлы
```

## Тестовый сценарий

### Успешная активация:

1. Запустить приложение
2. Ввести валидный license key
3. Нажать **Activate** → должен появиться ✓ и сертификат
4. Нажать **Validate** → статус VALID
5. Нажать **Heartbeat** → trust level обновится
6. Проверить Certificate Information → должны быть все данные

### Тест деактивации:

1. После активации нажать **Deactivate**
2. Подтвердить диалог
3. Certificate Information должен показать "No certificate"
4. Validate должен показать INVALID

### Тест ошибок:

1. Ввести неправильный license key → Activate должен fail
2. Validate без активации → должен fail
3. Heartbeat без активации → должен fail

## Отладка

### Логи SDK:

```bash
# SDK пишет в stdout
./build/license_test_app 2>&1 | tee app.log
```

### Файлы сертификатов:

```bash
# Проверить созданные файлы
ls -la /tmp/wxtest_certs/

# Должны быть:
# - private_key.pem (chmod 0600)
# - client_cert.pem
# - ca_cert.pem
# - cert_meta.json
```

### Проверка серверных логов:

```bash
# PHP error log
tail -f /var/log/php8.2-fpm.log

# Nginx error log
tail -f /var/log/nginx/error.log
```

## Интеграция с реальным приложением

Этот код показывает как интегрировать C SDK в GUI приложение:

```cpp
// 1. Инициализация клиента
ww_license_client* client = ww_license_client_create(
    "https://your-domain.com",  // API URL
    NULL,                        // auto machine_id
    "/path/to/certs"            // cert directory
);

// 2. Активация
ww_activation_result* result = ww_license_activate(client, license_key);
if (result->success) {
    // Запросить сертификат
    ww_certificate_result* cert = ww_license_request_certificate(client, license_key);
}

// 3. Валидация
ww_validation_result* val = ww_license_validate(client, license_key);

// 4. Heartbeat
ww_heartbeat_result* hb = ww_license_heartbeat(client, license_key);

// 5. Cleanup
ww_license_client_destroy(client);
```

## Notes

## Stateful Sync (Anti-Snapshot Protection)

- The client supports server-driven stateful sync using a rotating `sync_token`.
- Tokens are stored encrypted in the client's `cache_dir/sync_token.enc` file (AES-256-GCM).
- After a successful `activate` the client will persist `next_sync_token` when provided by the server.
- Every `heartbeat` includes `sync_token=current_sync_token` and rotates on successful responses containing
  `next_sync_token`.
- Server `action` directives are honored: `kill` stops sensitive operations and requires operator intervention;
  `suspend`/`warn` should be enforced by the application.
- Tokens are never logged in plaintext; the SDK masks them in diagnostics.

Recovery: If an instance is legitimately restored from backup, re-activation or contacting support may be required to
recover access.

- Приложение использует `/tmp/wxtest_certs/` для хранения сертификатов
- Machine ID генерируется автоматически на основе hardware hash
- Все операции логируются в Activity Log
- GUI обновляется синхронно (можно добавить threading для production)

## Что проверяет это приложение

✅ **Активация через GUI** → подтверждает что API activation работает  
✅ **Certificate issuance** → проверяет выдачу X.509 сертификатов  
✅ **Signed requests** → использует ECDSA подпись для validate/heartbeat  
✅ **Trust level tracking** → показывает реальные данные из heartbeat  
✅ **Certificate revocation** → проверяет deactivate + cert revoke  
✅ **Error handling** → отображает все ошибки API

Это полноценный тест текущей имплементации лицензионной системы!

## Misra check by scitools understand

```
./und -db "/Volumes/External/Code/license-test-app/license-test-app.und" \
report -codecheck -format csv "Results By Check Report" "/Volumes/External/Code/license-test-app/misra"
```