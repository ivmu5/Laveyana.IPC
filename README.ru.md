# Laveyana.IPC

[English](README.md) | Русский

Независимые от транспорта контракты для локального аутентифицированного межпроцессного обмена без интернета.

## Состояние

Начальная заготовка. Не готова к промышленному использованию. Не требует MAUI, сетевых сервисов или других пакетов Laveyana. Межбиблиотечные зависимости будут добавлены после согласования API. Сборка и выполнение проверок пока не подтверждены.

Конверты запросов и ответов и интерфейс аутентифицированного соединения. Прослушивание конечных точек, транспорт, сериализация, аутентификация, шифрование и выполнение команд пока не реализованы.

## Сборка и проверки

Требуется SDK .NET 10. Проверки — консольный проект без сторонних пакетов; ненулевой код завершения означает ошибку. GitHub Actions собирает проект на Windows и Linux, запускает проверки и сохраняет NuGet-пакеты как артефакты. Публикация на NuGet.org не включена.

```sh
dotnet restore Laveyana.IPC.slnx
dotnet build Laveyana.IPC.slnx -c Release --no-restore
dotnet run --project tests/Laveyana.IPC.Checks -c Release --no-build
dotnet pack src/Laveyana.IPC -c Release --no-build -o artifacts/packages
```

## Пример API

```csharp
using Laveyana.IPC;

var request = new IpcRequest(Guid.NewGuid(),
    "lavpulse.playback.volume.set", 1, ReadOnlyMemory<byte>.Empty);
// Envelope example only; no connection or serialization is implemented.
```

## Структура

```text
src/Laveyana.IPC/
tests/Laveyana.IPC.Checks/
.github/workflows/verify.yml
Directory.Build.props
Laveyana.IPC.slnx
```

## Дальнейшее развитие

Подключить Registry, Contracts, Security и Authorization. После анализа угроз начать с Windows Named Pipes текущего пользователя и стандартного TLS с взаимной аутентификацией через SslStream. Реализовать обнаружение, кадрирование, ограниченные очереди, корреляцию, отмену, согласование версий и проверку разрешений у получателя. Без внешней сети и обязательного координатора.

## Лицензия

[MIT](LICENSE). Лицензия относится к этой библиотеке, а не к конечным приложениям.
