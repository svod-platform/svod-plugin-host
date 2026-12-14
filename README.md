# svod-plugin-host

Управление динамическими плагинами и реестр запросов без интерфейса.

В `Product::plugins()` зарегистрируйте `Box::new(svod_plugin_host::PluginHost::new(root))`. Продукт выбирает каталог `root`. Хост проверяет манифест из `<root>/<package>/<version>` и запускает отдельный процесс через SDK. Нужны PostgreSQL, `Session` и RBAC.

`GET /plugin-host/packages` перечисляет установленные версии. `PUT /plugin-host/connections/{id}` создаёт подключение. Поддерживаются `POST` на `start`, `stop`, `restart`, `update`, `rollback`, `reinstall` и `DELETE` самого подключения. Для горячих настроек отправьте `PATCH` на `settings` с ревизией из `GET`.

`Registry::extend_openapi` дополняет документ продукта из активных подключений. Для интерактивных вызовов используйте `Connection::call`: он проверяет права и контракт. Пакеты исполняются от имени пользователя хоста. Размещайте только доверенные сборки.

На каждое подключение приходится 8 одновременных вызовов и до 16 ожидающих. Запросы и операции с объектами делят очередь. При переполнении или ожидании дольше двух секунд хост отвечает HTTP 503.

При `object_store: true` ключи доступны по `/plugin-host/connections/{id}/blobs/{key}` с раздельными правами `blobs.read`, `blobs.write`, `blobs.delete`. Предел записи — 1 046 528 байт.

## Сборка

Rust stable, редакция 2024, PostgreSQL, `protoc`. Рядом с каталогом этого крейта разместите репозитории организации [svod-platform](https://github.com/svod-platform): `svod-kernel` (0.4, ветка `migrate/jiff-diesel-2.4`), `svod-plugin-rbac`, `svod-plugin-protocol`, `svod-plugin-sdk`.

```sh
cargo test --locked
```

Подключение в продукте из соседнего каталога:

```toml
svod-plugin-host = { version = "0.1", path = "../svod-plugin-host" }
```
