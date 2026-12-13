# Laveyana.IPC

[English](README.md) | Русский

Основа локальной межпроцессной связи для .NET 10. Первая платформа — Windows. Без MAUI и внешних сетевых сервисов.

## Состояние

Экспериментальная версия, не готова к промышленному использованию. Реализованы ограниченное JSON-кадрирование и транспорт Windows Named Pipes для текущего пользователя. Транспорт не удостоверяет личность приложения. Добавлен адаптер взаимной TLS-аутентификации с явным доверием к SPKI. Реальная интеграция Security, Contracts, Registry и Authorization, диспетчеризация и подписки ещё не реализованы. Добавлен ограниченный обмен возможностями после TLS; автоматическое получение списка из реестра обработчиков пока отсутствует. Добавлен локальный каталог адресов с продлением аренды; автоматический heartbeat остаётся задачей хоста. Нельзя подключать прикладные обработчики напрямую к сырым соединениям.

## Сборка и проверки

```sh
dotnet restore Laveyana.IPC.slnx
dotnet build Laveyana.IPC.slnx -c Release --no-restore
dotnet run --project tests/Laveyana.IPC.Checks -c Release --no-build
dotnet pack src/Laveyana.IPC -c Release --no-build -o artifacts/packages
```

Консольные проверки без сторонних пакетов включают эталонные кадры и, на Windows, два дочерних процесса, конкурентные соединения, отказ повторного запуска слушателя, отмену и перезапуск. На других ОС Windows-проверки явно пропускаются. Тестовый echo намеренно не аутентифицирован и не является примером прикладной интеграции. Результаты CI необходимо сверять по конкретному коммиту. Публикация NuGet не включена.

## Пример API

```csharp
using Laveyana.IPC.Transport;

// Адрес экземпляра процесса; не удостоверение личности.
var endpoint = new IpcEndpoint("com.laveyana.lavpulse", Guid.NewGuid());
Console.WriteLine(endpoint.PipeName);
```

См. [транспорт](docs/API/transport.md), [wire-протокол](docs/API/protocol.md) [аутентификацию](docs/API/authentication.md), [обнаружение](docs/API/discovery.md), [возможности](docs/API/capabilities.md) и [интеграционный HANDOFF](docs/integration/HANDOFF.md). Для прикладных операций необходим адаптер аутентифицированной сессии с проверкой прав. TCP и автоматический сетевой fallback отсутствуют.

## Лицензия

[MIT](LICENSE).
