import {Fragment} from 'react';
import {
  Breadcrumb,
  BreadcrumbItem,
  Button,
  Card,
  CardBody,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  PageSection,
  TextArea,
  TextInput,
  Title,
} from '@patternfly/react-core';
import { CaretDownIcon } from '@patternfly/react-icons';
import { Support } from './support.jsx';
import { Invitations } from './invitations.jsx';
import androidEngineBuild from './android-engine-build.json';

// The controller writes the native value when it loads or clears a draft.
function Select(props) {
  return (
    <span className="pf-v6-c-form-control">
      <select {...props} />
      <span className="pf-v6-c-form-control__utilities" aria-hidden="true">
        <span className="pf-v6-c-form-control__toggle-icon">
          <CaretDownIcon />
        </span>
      </span>
    </span>
  );
}

export function Workspace() {
  return (
    <main id="workspace" tabIndex={-1} hidden>
      <div className="workspace-heading">
        <Breadcrumb aria-label="Расположение в панели">
          <BreadcrumbItem>Администрирование</BreadcrumbItem>
          <BreadcrumbItem isActive>
            <span id="section-context">Устройства</span>
          </BreadcrumbItem>
        </Breadcrumb>
      </div>
      <Reauthentication />
      <PendingOperation />
      <Devices />
      <Invitations />
      <Sources />
      <Drafts />
      <Publication />
      <Telemetry />
      <Support />
    </main>
  );
}

function Reauthentication() {
  return (
    <Card id="reauthentication" isCompact role="region" aria-labelledby="reauthentication-title" hidden>
      <CardTitle component="h2" id="reauthentication-title" tabIndex={-1}>Подтверждение входа</CardTitle>
      <CardBody>
        <p id="reauthentication-status">Для этой операции подтвердите вход в Keycloak. Правки в этой вкладке сохранятся.</p>
        <p id="reauthentication-unavailable" hidden>Подтверждение входа недоступно. Обратитесь к администратору; правки остаются в этой вкладке.</p>
        <div className="reauthentication-actions">
          <Button id="reauthentication-start" variant="primary" isDisabled>Подтвердить вход в Keycloak</Button>
          <Button id="reauthentication-check" variant="secondary" isDisabled>Проверить вход</Button>
        </div>
      </CardBody>
    </Card>
  );
}

function PendingOperation() {
  return (
    <div id="pending" hidden>
      <p>Изменение не подтверждено. Повтор использует ту же операцию.</p>
      <Button id="retry-save" variant="secondary">
        Повторить операцию
      </Button>
      <Button id="discard-save" variant="secondary">
        Отменить повтор и проверить версию на сервере
      </Button>
    </div>
  );
}

function Devices() {
  return (
    <PageSection
      hasBodyWrapper={false}
      className="workspace-page"
      aria-labelledby="inventory-title"
      hidden
    >
      <Title headingLevel="h1" size="2xl" id="inventory-title" tabIndex={-1}>
        Устройства
      </Title>
      <p id="inventory-help">
        Выберите устройство или введите ID из приложения.
      </p>
      <div id="device-owner-scope" hidden>
        <p id="device-owner-label" role="status" aria-atomic="true" tabIndex={-1}></p>
        <Button id="clear-device-owner" type="button" variant="link" isDisabled>
          Показать все доступные устройства
        </Button>
      </div>
      <details id="devices-disclosure" open>
      <summary>Доступные устройства</summary>
      <details id="user-picker">
        <summary>Найти пользователя</summary>
        <div className="device-filters">
          <div>
            <label htmlFor="user-search">Пользователь по ID</label>
            <TextInput id="user-search" type="search" autoComplete="off" spellCheck={false}
              aria-describedby="user-search-help" />
            <p id="user-search-help">Введите ID целиком или его начало. Оставьте поле пустым для списка доступных пользователей.</p>
          </div>
          <div>
            <Button id="search-users" type="button" variant="secondary" aria-controls="user-rows" isDisabled>
              Найти пользователей
            </Button>
            <Button id="cancel-users" type="button" variant="link" hidden>
              Отменить поиск
            </Button>
          </div>
        </div>
        <p id="users-status" role="status" aria-atomic="true"></p>
        <ul id="user-rows" aria-label="Выберите пользователя для просмотра устройств" hidden></ul>
        <Button id="more-users" type="button" variant="secondary" aria-controls="user-rows" isDisabled hidden>
          Следующие пользователи
        </Button>
      </details>
      <Button id="refresh-devices" variant="secondary" isDisabled>
        Обновить список
      </Button>
      <div id="device-filters" className="device-filters" hidden>
        <div>
          <label htmlFor="device-search">Поиск по загруженным ID</label>
          <TextInput id="device-search" type="search" maxLength={64} autoComplete="off" spellCheck={false} />
        </div>
        <div>
          <label htmlFor="device-filter">Показать</label>
          <Select id="device-filter" defaultValue="all" aria-describedby="device-filter-help">
            <option value="all">Все состояния</option>
            <option value="attention">Проблемы применения</option>
          </Select>
          <span id="device-filter-help" className="pf-v6-screen-reader">
            Проблемы применения учитываются только по актуальным отчётам об откате или ограничениях.
          </span>
          <label>
            <input id="device-favorites-only" type="checkbox" autoComplete="off" /> Только избранные в этой вкладке
          </label>
        </div>
        <Button id="search-all-devices" type="button" variant="secondary" isDisabled>
          <span id="search-devices-label">Найти по началу ID во всей базе</span>
        </Button>
        <Button id="clear-device-prefix" type="button" variant="link" hidden>
          Сбросить поиск по базе
        </Button>
      </div>
      <p id="devices-status" role="status" aria-atomic="true"></p>
      <details id="policy-incidents" hidden>
        <summary id="policy-incidents-title">Применение политик</summary>
        <p id="policy-incidents-scope"></p>
        <div className="device-list-scroll" role="region" aria-label="Отчёты по номеру выдачи на устройстве" tabIndex={0}>
          <table>
            <caption>Номер выдачи считается отдельно на каждом устройстве</caption>
            <thead><tr><th scope="col">Номер выдачи</th><th scope="col">Устройств</th><th scope="col">Актуальных отчётов</th><th scope="col">С проблемами</th><th scope="col">Архивных</th><th scope="col">Ожидается отчёт</th><th scope="col">Срок неизвестен</th></tr></thead>
            <tbody id="policy-incidents-rows"></tbody>
          </table>
        </div>
      </details>
      <details id="build-incidents" hidden>
        <summary>Состояние VPN по сборкам Android и ревизиям политик</summary>
        <p id="build-incidents-scope"></p>
        <Button id="build-incidents-load" type="button" variant="secondary" isDisabled>
          Сравнить сборки и ревизии
        </Button>
        <p id="build-incidents-status" role="status" aria-atomic="true"></p>
        <div id="build-incidents-view" className="device-list-scroll" role="region" aria-label="Состояние VPN по сборкам" tabIndex={0} hidden>
          <table className="pf-v6-c-table pf-m-compact">
            <caption>Последняя известная сборка. Статусы VPN показаны по отчётам за последние 3 минуты.</caption>
            <thead><tr>
              <th scope="col">Сборка</th><th scope="col">Устройств</th><th scope="col">С известным статусом</th>
              <th scope="col">Блокировка или восстановление</th><th scope="col">Без сети</th>
              <th scope="col">Статус неизвестен</th><th scope="col">Устарели</th>
            </tr></thead>
            <tbody id="build-incidents-rows"></tbody>
          </table>
        </div>
        <div id="revision-incidents-view" hidden>
          <p id="revision-incidents-status" role="status" aria-atomic="true"></p>
          <p>Номер выдачи считается отдельно на каждом устройстве. Одинаковые номера могут означать разные политики.</p>
          <p>Статус VPN учитывается, если отчёту меньше 3 минут и номер в нём совпадает с выдачей из загруженного списка.</p>
          <div className="device-list-scroll" role="region" aria-label="Состояние VPN по номерам выдачи" tabIndex={0}>
            <table className="pf-v6-c-table pf-m-compact">
              <caption>Состояние VPN по последней выдаче в списке устройств</caption>
              <thead><tr>
                <th scope="col">Номер выдачи</th><th scope="col">Устройств</th><th scope="col">С известным статусом</th>
                <th scope="col">Блокировка или восстановление</th><th scope="col">Без сети</th>
                <th scope="col">Статус неизвестен</th><th scope="col">Другой номер</th><th scope="col">Номер не указан</th>
                <th scope="col">Устарели</th><th scope="col">Без отчёта</th>
              </tr></thead>
              <tbody id="revision-incidents-rows"></tbody>
            </table>
          </div>
        </div>
      </details>
      <div id="devices-region" className="device-list-scroll" role="region" aria-label="Доступные устройства" tabIndex={0} hidden>
        <table className="pf-v6-c-table pf-m-compact">
          <caption>Доступные устройства. Отчёт об активации не подтверждает текущее подключение.</caption>
          <thead><tr><th scope="col">Устройство</th><th scope="col">Версия управляемых слоёв</th><th scope="col">Выданная политика</th><th scope="col">Последний отчёт</th><th scope="col">Получен сервером</th></tr></thead>
          <tbody id="device-rows"></tbody>
        </table>
      </div>
      <Button id="more-devices" variant="secondary" isDisabled hidden>
        Ещё устройства
      </Button>
      </details>
      <form id="inventory-form" className="inventory-form">
        <div>
          <label htmlFor="inventory-device">ID устройства</label>
          <TextInput
            id="inventory-device"
            autoComplete="off"
            maxLength={64}
            pattern={'[A-Za-z0-9_\\-]{1,64}'}
            spellCheck={false}
            aria-describedby="inventory-help"
            isRequired
          />
        </div>
        <Button id="load-inventory" variant="primary" type="submit" aria-label="Открыть карточку" isDisabled>
          <span>Открыть<span className="inventory-action-subject"> карточку</span></span>
        </Button>
        <Button id="device-revocation-read" variant="secondary" type="button" isDisabled
          aria-describedby="device-access-help" aria-controls="device-revocation-view">
          Статус доступа
        </Button>
      </form>
      <span id="device-access-help" className="pf-v6-screen-reader">
        Показывает регистрацию в SYN443 и сведения о пире NetBird.
      </span>
      <p id="inventory-status" role="status" aria-atomic="true" tabIndex={-1}></p>
      <p id="device-revocation-notice" role="status" aria-atomic="true" tabIndex={-1}></p>
      <section id="device-revocation-view" aria-labelledby="device-revocation-title" hidden>
        <Card isCompact>
          <CardTitle component="h3" id="device-revocation-title">Регистрация в SYN443 и NetBird</CardTitle>
          <CardBody>
            <p>Устройство <strong id="device-revocation-id"></strong></p>
            <p>Время проверки <time id="device-revocation-time"></time></p>
            <DescriptionList>
              <DescriptionListGroup>
                <DescriptionListTerm>Регистрация в SYN443</DescriptionListTerm>
                <DescriptionListDescription><span id="device-revocation-access"></span></DescriptionListDescription>
              </DescriptionListGroup>
              <DescriptionListGroup>
                <DescriptionListTerm>Пир NetBird</DescriptionListTerm>
                <DescriptionListDescription>
                  <span id="device-revocation-peer"></span>
                  <p>Текущее подключение к NetBird проверьте в приложении на устройстве.</p>
                </DescriptionListDescription>
              </DescriptionListGroup>
              <DescriptionListGroup>
                <DescriptionListTerm>Внешние прокси</DescriptionListTerm>
                <DescriptionListDescription>
                  SYN443 не поддерживает отзыв выданных внешних профилей. Для их отключения обратитесь к провайдеру.
                </DescriptionListDescription>
              </DescriptionListGroup>
            </DescriptionList>
            <p>Статус регистрации не подтверждает завершение всех сессий или отключение VPN на устройстве.</p>
          </CardBody>
        </Card>
      </section>
      <Button id="device-revocation-start" type="button" variant="danger" isDisabled hidden
        aria-expanded="false" aria-controls="device-revocation-review">
        Заблокировать устройство
      </Button>
      <section id="device-revocation-review" aria-labelledby="device-revocation-heading" hidden>
        <Card isCompact>
          <CardTitle component="h3" id="device-revocation-heading" tabIndex={-1}>
            Заблокировать потерянное устройство?
          </CardTitle>
          <CardBody>
            <p id="device-revocation-target">ID устройства - <strong id="device-revocation-review-id"></strong></p>
            <p id="device-revocation-effect">
              Действие необратимо. Устройство потеряет доступ к SYN443, а его сеансы в SYN443 завершатся.
              Запись об устройстве останется в базе.
            </p>
            <p>
              Управляемый пир NetBird отзывается отдельно. Проверьте его статус после блокировки.
              Работающий VPN и кеш на устройстве могут сохраниться. Доступ к внешним прокси отзовите у провайдера.
            </p>
            <p>Потребуется недавнее подтверждение входа с MFA. Проверка ID действует три минуты.</p>
            <label htmlFor="device-revocation-confirm">Повторите точный ID устройства</label>
            <TextInput id="device-revocation-confirm" autoComplete="off" spellCheck={false} autoCapitalize="none"
              aria-describedby="device-revocation-target device-revocation-hint" maxLength={65} isRequired />
            <p id="device-revocation-hint" role="status" aria-atomic="true"></p>
            <div className="diagnostic-window-actions">
              <Button id="device-revocation-cancel" variant="secondary" type="button">Отмена</Button>
              <Button id="device-revocation-apply" variant="danger" type="button" isDisabled
                aria-describedby="device-revocation-target device-revocation-effect">
                Заблокировать безвозвратно
              </Button>
            </div>
          </CardBody>
        </Card>
      </section>
      <Button id="device-revocation-verify" type="button" variant="secondary" isDisabled hidden>
        <span id="device-revocation-verify-label">Проверить результат</span>
      </Button>
      <Button id="device-revocation-clear" variant="link" type="button" hidden>
        Очистить проверку
      </Button>
      <div id="inventory-view" role="region" aria-label="Конфигурация выбранного устройства" tabIndex={-1} hidden>
        <div
          className="inventory-summary"
          role="group"
          aria-label={'Состояние устройства'}
        >
          <Card isCompact>
            <CardTitle component="h3">Состояние VPN</CardTitle>
            <CardBody>
              <p id="inventory-runtime"></p>
              <small id="inventory-runtime-detail"></small>
              <small id="inventory-runtime-selector" hidden></small>
              <time id="inventory-runtime-time" hidden></time>
              <Button id="inventory-runtime-engines" variant="link" isInline hidden>
                Версии движков сборки
              </Button>
            </CardBody>
          </Card>
          <Card isCompact>
            <CardTitle component="h3">Назначение управляемых слоёв</CardTitle>
            <CardBody>
              <p id="inventory-state"></p>
              <p id="inventory-assignment-note" hidden></p>
            </CardBody>
          </Card>
          <Card isCompact>
            <CardTitle component="h3">Выданная политика</CardTitle>
            <CardBody>
              <p id="inventory-issued"></p>
              <p id="inventory-issued-algorithm" hidden></p>
            </CardBody>
          </Card>
          <Card isCompact>
            <CardTitle component="h3">Применение политики</CardTitle>
            <CardBody>
              <p id="inventory-report"></p>
              <time id="inventory-report-time" hidden></time>
              <p id="inventory-application" role="status" aria-atomic="true"></p>
            </CardBody>
          </Card>
        </div>
        <div className="device-actions">
          <a href="#layer-title" className="pf-v6-c-button pf-m-link">
            Открыть публикацию
          </a>
          <Button id="refresh-runtime" variant="secondary" isDisabled>Обновить состояние</Button>
          <Button id="return-devices" type="button" variant="link">К списку устройств</Button>
        </div>
        <details id="diagnostic-window">
          <summary>Диагностическое окно</summary>
          <p>Запрос сохраняется на сервере. Он не запускает сбор данных на устройстве.</p>
          <p id="diagnostic-window-status" role="status" aria-atomic="true"></p>
          <p id="diagnostic-window-expiry" hidden>Окончание запроса <time id="diagnostic-window-time"></time></p>
          <div className="diagnostic-window-actions">
            <Button id="diagnostic-window-read" variant="secondary" isDisabled>Проверить запрос</Button>
            <div>
              <label htmlFor="diagnostic-window-duration">Длительность</label>
              <Select id="diagnostic-window-duration" defaultValue="300" disabled>
                <option value="60">1 минута</option>
                <option value="300">5 минут</option>
                <option value="600">10 минут</option>
                <option value="900">15 минут</option>
              </Select>
            </div>
            <Button id="diagnostic-window-create" variant="secondary" isDisabled>Создать запрос</Button>
            <Button id="diagnostic-window-cancel" variant="danger" isDisabled hidden>Отменить запрос</Button>
            <Button id="diagnostic-window-retry" variant="secondary" isDisabled hidden>Повторить действие</Button>
            <Button id="diagnostic-window-result-load" variant="secondary" aria-controls="diagnostic-window-result" isDisabled hidden>Загрузить результат</Button>
          </div>
          <p id="diagnostic-window-result-status" role="status" aria-atomic="true"></p>
          <section id="diagnostic-window-result" aria-label="Результат диагностического окна" hidden>
            <p>Принято сервером <time id="diagnostic-window-result-time"></time></p>
            <DescriptionList isCompact>
              {[
                ['lifecycle','Жизненный цикл'],
                ['recovery','Восстановление'],
                ['network','Сеть'],
                ['dns','DNS'],
                ['transport','Транспорт'],
                ['engine','VPN-движок'],
                ['engine_failure','Ошибки VPN-движка'],
              ].map(([key,label])=>(
                <DescriptionListGroup key={key}>
                  <DescriptionListTerm>{label}</DescriptionListTerm>
                  <DescriptionListDescription id={'diagnostic-counter-'+key}></DescriptionListDescription>
                </DescriptionListGroup>
              ))}
            </DescriptionList>
          </section>
        </details>
        <details id="device-support-status" hidden>
          <summary>Статус VPN по запросу</summary>
          <p>Устройство <strong id="device-support-status-device"></strong></p>
          <div className="diagnostic-window-actions">
            <div>
              <label htmlFor="device-support-status-duration">Срок запроса</label>
              <Select id="device-support-status-duration" defaultValue="300" disabled>
                <option value="60">1 минута</option><option value="300">5 минут</option>
                <option value="600">10 минут</option><option value="900">15 минут</option>
              </Select>
            </div>
            <label><input id="device-support-status-request-confirm" type="checkbox" disabled /> Подтверждаю запрос статуса</label>
            <Button id="device-support-status-request" variant="secondary" isDisabled>Запросить статус</Button>
          </div>
          <div className="diagnostic-window-actions device-support-status-command-actions">
            <div>
              <label htmlFor="device-support-status-command">Идентификатор запроса</label>
              <TextInput id="device-support-status-command" type="text" maxLength={43} autoComplete="off" spellCheck={false} isDisabled />
            </div>
            <Button id="device-support-status-get" variant="secondary" isDisabled>Проверить запрос</Button>
            <Button id="device-support-status-result-read" variant="secondary" isDisabled>Прочитать результат</Button>
            <label><input id="device-support-status-cancel-confirm" type="checkbox" disabled /> Подтверждаю отмену</label>
            <Button id="device-support-status-cancel" variant="danger" isDisabled>Отменить запрос</Button>
            <Button id="device-support-status-retry" variant="secondary" isDisabled hidden>Повторить отправку</Button>
          </div>
          <p id="device-support-status-notice" role="status" aria-atomic="true"></p>
          <section id="device-support-status-metadata" aria-label="Метаданные запроса статуса VPN" hidden>
            <p id="device-support-status-state"></p>
            <p>Создан <time id="device-support-status-requested-at"></time> · срок до <time id="device-support-status-expires-at"></time></p>
          </section>
          <section id="device-support-status-result" aria-label="Принятый снимок статуса VPN" hidden>
            <p>Снято между <time id="device-support-status-captured-after"></time> и <time id="device-support-status-captured-before"></time></p>
            <p>Принято сервером <time id="device-support-status-accepted-at"></time></p>
            <dl id="device-support-status-result-facts" className="inventory-list"></dl>
          </section>
        </details>
        <details id="device-assigned-route" hidden>
          <summary>Проверка назначенного маршрута</summary>
          <p>Устройство <strong id="device-assigned-route-device"></strong></p>
          <div id="device-assigned-route-request-fields">
          <p>Используются только проверки назначенной политики. Для запуска нужно отдельное согласие на телефоне.</p>
          <div className="diagnostic-window-actions">
            <Button id="device-assigned-route-load" variant="secondary" isDisabled>Загрузить профили проверки</Button>
            <Button id="device-assigned-route-cancel-read" variant="link" isDisabled>Отменить загрузку</Button>
          </div>
          <p id="device-assigned-route-coverage" role="status" aria-atomic="true"></p>
          <div className="diagnostic-window-actions">
            <div>
              <label htmlFor="device-assigned-route-profile">Назначенный профиль проверки</label>
              <Select id="device-assigned-route-profile" defaultValue="" disabled>
                <option value="">Сначала загрузите профили</option>
              </Select>
            </div>
            <div>
              <label htmlFor="device-assigned-route-duration">Срок запроса проверки</label>
              <Select id="device-assigned-route-duration" defaultValue="300" disabled>
                <option value="60">1 минута</option><option value="300">5 минут</option>
                <option value="600">10 минут</option><option value="900">15 минут</option>
              </Select>
            </div>
            <label><input id="device-assigned-route-confirm" type="checkbox" disabled /> Подтверждаю запрос проверки маршрута</label>
            <Button id="device-assigned-route-request" variant="primary" isDisabled>Запросить проверку</Button>
            <Button id="device-assigned-route-retry" variant="secondary" isDisabled hidden>Повторить после подтверждения входа</Button>
          </div>
          </div>
          <p id="device-assigned-route-notice" role="status" aria-atomic="true"></p>
          <section id="device-assigned-route-metadata" aria-label="Запрос назначенной проверки" hidden>
            <p id="device-assigned-route-state"></p>
            <label htmlFor="device-assigned-route-command">Идентификатор запроса проверки</label>
            <TextInput id="device-assigned-route-command" type="text" readOnlyVariant="default" />
            <p>Срок до <time id="device-assigned-route-expires-at"></time></p>
          </section>
          <section id="device-assigned-route-result-section" aria-label="Сохранённый результат проверки маршрута" hidden>
            <p>Сохранённая проверка может отличаться от текущего состояния маршрута.</p>
            <div className="diagnostic-window-actions">
              <Button id="device-assigned-route-result-load" variant="secondary" style={{whiteSpace:'normal',maxWidth:'100%'}} aria-controls="device-assigned-route-result-view" isDisabled>Загрузить сохранённый результат</Button>
              <Button id="device-assigned-route-result-cancel" variant="link" style={{whiteSpace:'normal',maxWidth:'100%'}} isDisabled>Прервать загрузку результата</Button>
            </div>
            <p id="device-assigned-route-result-notice" role="status" aria-atomic="true"></p>
            <div id="device-assigned-route-result-view" hidden>
              <DescriptionList isCompact>
                <DescriptionListGroup><DescriptionListTerm>Итог проверки</DescriptionListTerm><DescriptionListDescription id="device-assigned-route-result-outcome" /></DescriptionListGroup>
                <DescriptionListGroup><DescriptionListTerm>Ревизия политики</DescriptionListTerm><DescriptionListDescription id="device-assigned-route-result-policy" /></DescriptionListGroup>
                <DescriptionListGroup><DescriptionListTerm>Ревизия профиля</DescriptionListTerm><DescriptionListDescription id="device-assigned-route-result-profile" /></DescriptionListGroup>
                <DescriptionListGroup><DescriptionListTerm>Принято сервером</DescriptionListTerm><DescriptionListDescription><time id="device-assigned-route-result-accepted" /></DescriptionListDescription></DescriptionListGroup>
                <DescriptionListGroup><DescriptionListTerm>Доступно до</DescriptionListTerm><DescriptionListDescription><time id="device-assigned-route-result-until" /></DescriptionListDescription></DescriptionListGroup>
              </DescriptionList>
              <ol id="device-assigned-route-result-checks" aria-label="Итоги отдельных проверок" />
            </div>
          </section>
        </details>
        <details id="device-support-archive" hidden>
          <summary>Запросить диагностический архив</summary>
          <p>Устройство <strong id="device-support-archive-device"></strong></p>
          <div id="device-support-archive-request-fields">
            <p>Пользователь сможет просмотреть архив и сам решит, отправлять ли его.</p>
            <div className="diagnostic-window-actions">
              <div>
                <label htmlFor="device-support-archive-duration">Срок запроса архива</label>
                <Select id="device-support-archive-duration" defaultValue="300" disabled>
                  <option value="60">1 минута</option>
                  <option value="300">5 минут</option>
                  <option value="900">15 минут</option>
                </Select>
              </div>
              <label><input id="device-support-archive-confirm" type="checkbox" disabled /> Подтверждаю запрос архива</label>
              <Button id="device-support-archive-request" variant="secondary" isDisabled>Отправить запрос архива</Button>
              <Button id="device-support-archive-retry" variant="secondary" isDisabled hidden>Повторить запрос архива</Button>
            </div>
          </div>
          <p id="device-support-archive-notice" role="status" aria-atomic="true"></p>
          <section id="device-support-archive-metadata" aria-label="Состояние запроса архива" hidden>
            <p>Запрос создан. Для отправки архива нужно подтверждение на устройстве.</p>
            <p>Срок до <time id="device-support-archive-expires-at"></time></p>
          </section>
          <div className="diagnostic-window-actions device-support-status-command-actions">
            <div>
              <label htmlFor="device-support-archive-download-command">ID запроса архива</label>
              <TextInput id="device-support-archive-download-command" spellCheck={false} autoComplete="off" maxLength={43} isDisabled />
            </div>
            <Button id="device-support-archive-get" variant="secondary" aria-controls="device-support-archive-state" isDisabled hidden>Обновить состояние</Button>
            <div id="device-support-archive-download-fields" hidden>
              <Button id="device-support-archive-download" variant="secondary" isDisabled>Скачать архив</Button>
            </div>
          </div>
          <p id="device-support-archive-state" role="status" aria-atomic="true"></p>
        </details>
        <details id="device-support-reconnect" hidden>
          <summary>Предложить переподключение</summary>
          <p>Устройство <strong id="device-support-reconnect-device"></strong></p>
          <p>Пользователь решит на устройстве, когда переподключиться.</p>
          <div className="diagnostic-window-actions">
            <div>
              <label htmlFor="device-support-reconnect-duration">Срок предложения</label>
              <Select id="device-support-reconnect-duration" defaultValue="300" disabled>
                <option value="60">1 минута</option><option value="300">5 минут</option>
                <option value="600">10 минут</option><option value="900">15 минут</option>
              </Select>
            </div>
            <label><input id="device-support-reconnect-confirm" type="checkbox" disabled /> Подтверждаю отправку предложения</label>
            <Button id="device-support-reconnect-request" variant="secondary" isDisabled>Отправить предложение</Button>
            <Button id="device-support-reconnect-retry" variant="secondary" isDisabled hidden>Повторить отправку предложения</Button>
          </div>
          <p id="device-support-reconnect-notice" role="status" aria-atomic="true"></p>
          <section id="device-support-reconnect-metadata" aria-label="Состояние предложения переподключиться" hidden>
            <p id="device-support-reconnect-state"></p>
            <p>Создано <time id="device-support-reconnect-requested-at"></time> · срок до <time id="device-support-reconnect-expires-at"></time></p>
          </section>
        </details>
        <details id="inventory-history" hidden>
          <summary>Последние изменения конфигурации</summary>
          <Button id="inventory-history-load" variant="secondary">Сравнить опубликованные версии</Button>
          <Button id="inventory-history-decision-rollback" variant="secondary" isDisabled hidden>Черновик отката алгоритма</Button>
          <Button id="inventory-history-device-restore" variant="secondary" isDisabled hidden>Вернуть настройки устройства</Button>
          <p id="inventory-history-status" role="status" aria-atomic="true"></p>
          <ul id="inventory-history-publications" hidden></ul>
          <ul id="inventory-history-diff"></ul>
        </details>
        <details id="inventory-issued-settings" hidden>
          <summary>Настройки выданной политики</summary>
          <p>Последняя политика, подписанная сервером. Учётные данные и адреса проверок скрыты.</p>
          <section id="issued-path" aria-labelledby="issued-path-heading" hidden>
            <h3 id="issued-path-heading">Маршрут по выданной политике</h3>
            <label htmlFor="issued-path-select">Выход для просмотра</label>
            <Select id="issued-path-select"></Select>
            <p id="issued-path-note"></p>
            <ol id="issued-path-steps" aria-label="Порядок соединения"></ol>
          </section>
          <pre id="inventory-issued-config"></pre>
        </details>
        <details id="inventory-details">
          <summary>Технические данные</summary>
          <dl id="inventory-meta"></dl>
          <h3>Наследованные слои</h3>
          <ul id="inventory-layers"></ul>
          <h3>Действующие переносимые настройки</h3>
          <pre id="inventory-effective"></pre>
          <h3>Источники полей</h3>
          <ul id="inventory-fields"></ul>
          <h3>Ограничения</h3>
          <ul id="inventory-restrictions"></ul>
        </details>
      </div>
      <details id="android-engine-build" data-build-code={androidEngineBuild.versionCode}>
        <summary>Движки проверенной сборки Android</summary>
        <p>Android {androidEngineBuild.versionName} · код {androidEngineBuild.versionCode}</p>
        <DescriptionList isCompact>
          {Object.entries(androidEngineBuild.engines).map(([name, revision]) => (
            <DescriptionListGroup key={name}>
              <DescriptionListTerm>{name}</DescriptionListTerm>
              <DescriptionListDescription><code>{revision}</code></DescriptionListDescription>
            </DescriptionListGroup>
          ))}
        </DescriptionList>
        <p><a href={'https://github.com/nd4y/syn443-android/tree/' + androidEngineBuild.androidRevision}>
          Исходники проверенной сборки
        </a></p>
      </details>
    </PageSection>
  );
}

function Sources() {
  return (
    <PageSection
      hasBodyWrapper={false}
      aria-labelledby="sources-title"
      hidden
      className="workspace-page"
    >
      <Title headingLevel="h1" size="2xl" id="sources-title" tabIndex={-1}>
        Источники
      </Title>
      <p id="source-revocation-note">
        Отключение источника, отзыв подписки и удаление настроек в панели не гарантируют отзыв уже выданных
        внешних профилей. Чтобы прекратить доступ, отзовите профили у провайдера.
      </p>
      <label htmlFor="owner">ID пользователя</label>
      <TextInput id="owner" autoComplete="off" maxLength={128} />
      <Button id="load-sources" variant="secondary" isDisabled>
        Загрузить источники
      </Button>
      <ul id="sources"></ul>
      <Button id="more-sources" variant="secondary" isDisabled>
        Следующая страница
      </Button>
      <h3>Профили источника</h3>
      <ul id="profiles" tabIndex={-1} aria-label="Профили источника"></ul>
      <section id="source-details" hidden aria-labelledby="source-details-title">
        <h3 id="source-details-title" tabIndex={-1}>Версия и трафик подписки</h3>
        <DescriptionList>
          {[
            ['source-snapshot-name','Источник и версия'],['source-snapshot-modes','Режимы сети'],
            ['source-snapshot-time','Версия получена'],['source-snapshot-until','Версия пригодна до'],
            ['source-traffic-time','Данные о трафике от провайдера'],['source-traffic-used','Использовано'],
            ['source-traffic-limit','Лимит'],['source-traffic-left','Осталось'],
            ['source-traffic-expiry','Подписка у провайдера действует до'],
          ].map(([id, label]) => <DescriptionListGroup key={id}>
            <DescriptionListTerm>{label}</DescriptionListTerm>
            <DescriptionListDescription>{['source-snapshot-time','source-snapshot-until','source-traffic-time','source-traffic-expiry'].includes(id)
              ? <time id={id}></time> : <span id={id}></span>}</DescriptionListDescription>
          </DescriptionListGroup>)}
        </DescriptionList>
      </section>
      <h3 id="source-editor-title" tabIndex={-1}>Настройки источника</h3>
      <Button id="new-source" variant="secondary" isDisabled>
        Новый источник
      </Button>
      <p id="source-version">Источник не выбран</p>
      <p id="source-resource-disabled" role="status" hidden>
        Ресурс отключён. Можно отключить связанный источник. Чтобы снова изменить или включить его,
        включите ресурс и обновите зависимости.
      </p>
      <section id="source-dependencies" hidden aria-labelledby="source-dependencies-title">
        <h3 id="source-dependencies-title">Профили в маршрутах</h3>
        <p id="source-dependencies-summary" role="status"></p>
        <ul id="source-dependencies-profiles" hidden></ul>
        <Button id="source-dependencies-more" variant="link" hidden>Показать ещё профили</Button>
        <Button id="source-dependencies-refresh" variant="link" isDisabled>Обновить зависимости</Button>
        <section id="source-replace" hidden aria-labelledby="source-replace-title">
          <h4 id="source-replace-title">Замена в открытом черновике</h4>
          <p id="source-replace-status" role="status" tabIndex={-1}></p>
          <div id="source-replace-fields" hidden>
            <label htmlFor="source-replace-profile">Используемый профиль</label>
            <Select id="source-replace-profile" disabled />
            <label htmlFor="source-replace-source">ID нового источника</label>
            <TextInput id="source-replace-source" maxLength={48} autoComplete="off" spellCheck={false} isDisabled />
            <label htmlFor="source-replace-target">ID нового профиля</label>
            <TextInput id="source-replace-target" maxLength={128} autoComplete="off" spellCheck={false} isDisabled />
            <Button id="source-replace-preview" type="button" variant="secondary" isDisabled
              aria-controls="source-replace-review">Показать замену</Button>
            <div id="source-replace-review" hidden>
              <p id="source-replace-summary" tabIndex={-1}></p>
              <ul id="source-replace-tags" aria-label="Изменяемые теги выходов"></ul>
              <p>Проверим доступ к новому профилю и изменим только текст черновика.
                Сохранение и публикация выполняются отдельно.</p>
              <Button id="source-replace-apply" type="button" variant="primary" isDisabled>Заменить в открытом черновике</Button>
            </div>
          </div>
          <a href="#draft-title">К личному черновику</a>
        </section>
      </section>
      <section id="source-review" hidden aria-labelledby="source-review-title">
        <h3 id="source-review-title">Обновление в карантине</h3>
        <Button id="source-review-load" variant="secondary" isDisabled>Сравнить версии</Button>
        <div id="source-review-comparison" hidden>
          <p id="source-review-summary" role="status"></p>
          <ul id="source-review-changes"></ul>
          <Button id="source-review-more" variant="link" hidden>Показать ещё изменения</Button>
          <label><input id="source-review-confirm" type="checkbox" disabled /> Я проверил изменения в подписке</label>
          <Button id="source-review-approve" variant="primary" isDisabled>Принять версию</Button>
          <Button id="source-review-reject" variant="secondary" isDisabled>Отклонить версию</Button>
        </div>
      </section>
      <form id="source-form">
        <label htmlFor="source-id">ID источника</label>
        <TextInput
          id="source-id"
          autoComplete="off"
          maxLength={48}
          isRequired
        />
        <label htmlFor="source-owner">ID владельца</label>
        <TextInput
          id="source-owner"
          autoComplete="off"
          maxLength={128}
          isRequired
        />
        <label htmlFor="source-name">Название</label>
        <TextInput
          id="source-name"
          autoComplete="off"
          maxLength={256}
          isRequired
        />
        <label htmlFor="source-mode">Получение профилей</label>
        <Select id="source-mode" aria-describedby="source-provider-info">
          <option value="server">{'HTTPS на сервере'}</option>
          <option value="device">{'HTTPS на устройстве по Wi-Fi'}</option>
          <option value="manual">{'Ручной импорт'}</option>
          <option value="resource">{'Remnawave API'}</option>
        </Select>
        <p id="source-provider-info">
          <strong id="source-provider-kind"></strong>
          <span id="source-server-agent" hidden> Сервер передаёт <code>User-Agent</code> <code>SYN443-Server/1</code>.</span>
        </p>
        <div id="source-device-settings" hidden>
          <label htmlFor="source-device">ID устройства для загрузки</label>
          <TextInput id="source-device" autoComplete="off" maxLength={128} />
          <p>
            После привязки изменить устройство нельзя. Для загрузки устройство
            должно быть онлайн по Wi-Fi и запустить SYN443.
          </p>
        </div>
        <label htmlFor="source-format">Формат</label>
        <Select id="source-format">
          <option value="uri">{'URI'}</option>
          <option value="base64">{'Base64'}</option>
          <option value="singbox">{'sing-box'}</option>
          <option value="xray">{'Xray'}</option>
          <option value="mihomo">{'Mihomo'}</option>
        </Select>
        <div id="provider-settings" hidden>
          <label htmlFor="source-resource">ID ресурса Remnawave</label>
          <TextInput id="source-resource" autoComplete="off" maxLength={48} />
          <Button id="inspect-provider" type="button" variant="secondary" isDisabled>
            Посмотреть ресурс
          </Button>
          <div role="status" aria-live="polite"><dl id="provider-details" /></div>
          <details id="provider-editor" hidden>
            <summary>Изменить ресурс Remnawave</summary>
            <label htmlFor="provider-edit-name">Название ресурса</label>
            <TextInput id="provider-edit-name" autoComplete="off" maxLength={256} />
            <label><input id="provider-edit-enabled" type="checkbox" /> Разрешить синхронизацию</label>
            <div id="provider-impact" hidden>
              <p id="provider-impact-text" aria-live="polite" />
              <label><input id="provider-impact-confirm" type="checkbox" /> Подтверждаю изменение синхронизации</label>
            </div>
            <Button id="provider-edit-save" type="button" variant="secondary" isDisabled>Сохранить ресурс</Button>
          </details>
          <label htmlFor="source-external">ID пользователя в Remnawave</label>
          <TextInput id="source-external" autoComplete="off" maxLength={15} />
        </div>
        <label htmlFor="source-until">Разрешён до</label>
        <input id="source-until" type="datetime-local" required />
        <label htmlFor="source-refresh">Интервал обновления, секунды</label>
        <input
          id="source-refresh"
          type="number"
          min="60"
          max="86400"
          defaultValue="3600"
          required
        />
        <label htmlFor="source-stale">
          Допустимый возраст профилей, секунды
        </label>
        <input
          id="source-stale"
          type="number"
          min="300"
          max="604800"
          defaultValue="86400"
          required
        />
        <label htmlFor="source-modes">Режимы сети</label>
        <select id="source-modes" multiple size={4} defaultValue={['wifi']}>
          <option value="home_wifi">Домашний Wi-Fi</option>
          <option value="wifi">Wi-Fi</option>
          <option value="cellular_restricted">LTE с ограничениями</option>
          <option value="cellular">LTE</option>
        </select>
        <label>
          <input id="source-enabled" type="checkbox" defaultChecked /> Включён
        </label>
        <section id="source-retire" hidden aria-labelledby="source-retire-title">
          <h4 id="source-retire-title">Отключение источника</h4>
          <p id="source-retire-summary" role="status"></p>
          <Button id="source-retire-reload" variant="link" type="button" isDisabled>
            Обновить сведения перед отключением
          </Button>
          <label>
            <input id="source-retire-confirm" type="checkbox" disabled aria-describedby="source-retire-summary" />
            Подтверждаю отключение источника
          </label>
        </section>
        <label htmlFor="source-secret-operation">Учётные данные</label>
        <Select id="source-secret-operation">
          <option value="keep">{'Сохранить прежние'}</option>
          <option value="replace">{'Заменить'}</option>
          <option value="delete">{'Удалить'}</option>
        </Select>
        <p id="source-withdraw-hint" hidden role="status">
          Для удаления учётных данных отключите источник. Чтобы снова включить загрузку,
          выберите «Заменить» и укажите действующие данные.
        </p>
        <label htmlFor="source-secret">Новые параметры HTTPS, JSON</label>
        <TextArea
          resizeOrientation="vertical"
          id="source-secret"
          rows={5}
          maxLength={65536}
          autoComplete="off"
          spellCheck={false}
        ></TextArea>
        <p>
          Укажите url. При необходимости добавьте headers, redirectOrigins,
          rootCa и allowedNetworks. Прежние значения скрыты. Для замены
          подтвердите вход с помощью MFA.
        </p>
        <p>
          Если провайдер разрешил общий виртуальный клиент SYN443 для этого
          источника, укажите в clientId выделенный ему UUIDv4 строчными буквами.
          В остальных случаях пропустите поле. Не копируйте ID устройства
          и не добавляйте X-HWID в headers.
        </p>
        <Button id="save-source" variant="primary" type="submit" isDisabled>
          Сохранить источник
        </Button>
      </form>
      <Button id="sync-source" variant="secondary" isDisabled>
        Обновить профили
      </Button>
      <Button id="source-job" variant="secondary" isDisabled>
        Проверить задание
      </Button>
      <p id="job-status" role="status"></p>
      <label htmlFor="source-import-file">Файл подписки до 10 МиБ</label>
      <input id="source-import-file" type="file" disabled />
      <Button id="source-import" variant="secondary" isDisabled>
        Импортировать в ручной источник
      </Button>
      <h3>История заданий источника</h3>
      <Button id="source-history" variant="secondary" isDisabled>
        Загрузить историю
      </Button>
      <Button id="source-history-more" variant="secondary" isDisabled>
        Более ранние задания
      </Button>
      <p id="source-history-status" role="status"></p>
      <ul id="source-history-list"></ul>
      <h3>Получатели источника</h3>
      <Button id="source-shares-load" variant="secondary" isDisabled>
        Загрузить получателей
      </Button>
      <p id="source-shares-revision"></p>
      <ul id="source-shares-list"></ul>
      <label htmlFor="source-shares-kind">Тип получателя</label>
      <Select id="source-shares-kind" disabled>
        <option value="user">{'Пользователь'}</option>
        <option value="device">{'Устройство'}</option>
        <option value="group">{'Группа'}</option>
      </Select>
      <label htmlFor="source-shares-id">ID получателя</label>
      <TextInput
        id="source-shares-id"
        maxLength={128}
        autoComplete="off"
        isDisabled
      />
      <Button id="source-shares-add" variant="secondary" isDisabled>
        Добавить получателя
      </Button>
      <label>
        <input id="source-shares-confirm" type="checkbox" disabled />
        Подтверждаю новый список. Сервер проверит права и свежую MFA.
      </label>
      <Button id="source-shares-save" variant="secondary" isDisabled>
        Сохранить получателей
      </Button>
    </PageSection>
  );
}

function ReferencePlanInputs() {
  const input = (name, label, length, inputMode = 'text') => (
    <Fragment key={name}>
      <label htmlFor={'reference-' + name}>{label}</label>
      <TextInput id={'reference-' + name} inputMode={inputMode} maxLength={length} autoComplete="off" />
    </Fragment>
  );
  return (
    <details id="reference-inputs" hidden>
      <summary>Начальный план для устройства</summary>
      <fieldset id="reference-controls" disabled>
        <legend>Настройки первого плана</legend>
        <label htmlFor="reference-kind">Назначение устройства</label>
        <Select id="reference-kind" defaultValue="invited">
          <option value="invited">Приглашённый пользователь</option>
          <option value="personal">Личное устройство администратора с NetBird</option>
        </Select>
        {input('source', 'ID разрешённого источника подписки', 48)}
        {input('profile', 'ID интернет-профиля в источнике', 128)}
        {input('health', 'URL подтверждения подключения (HTTPS 204)', 2048, 'url')}
        {input('dns', 'Имя DNS-сервера с поддержкой TLS через интернет-профиль', 253)}
        <fieldset id="reference-personal" hidden disabled>
          <legend>Личная сеть NetBird</legend>
          {input('management', 'HTTPS-адрес сервера управления', 2048, 'url')}
          {input('overlay', 'ID оверлея', 64)}
          {input('resource', 'ID назначенного ресурса NetBird', 64)}
          {input('network', 'ID сети NetBird', 64)}
          {input('epoch', 'Версия идентичности NetBird', 16, 'numeric')}
          {input('suffix', 'Внутренний DNS-суффикс', 253)}
          {input('prefix', 'Сеть за NetBird в формате IPv4/CIDR', 18)}
          <label htmlFor="reference-netbird-mode">Подключение NetBird</label>
          <Select id="reference-netbird-mode" defaultValue="direct" aria-describedby="reference-netbird-hint">
            <option value="direct">Напрямую</option>
            <option value="vless">Через VLESS</option>
          </Select>
          <p id="reference-netbird-hint">
            <span id="reference-direct-note">Если прямое соединение с пиром недоступно, NetBird может использовать ретранслятор.</span>
            <span id="reference-vless-note" hidden>Сервер должен подтвердить, что выбранный интернет-профиль поддерживает VLESS. В этом режиме ожидание P2P не настраивается.</span>
          </p>
          <label htmlFor="reference-ice-timeout">Ожидание прямого соединения P2P, с</label>
          <TextInput id="reference-ice-timeout" inputMode="numeric" autoComplete="off" maxLength={16}
            aria-describedby="reference-ice-help" />
          <p id="reference-ice-help">От 2 до 30 секунд. Оставьте поле пустым для стандартного значения 8 секунд.</p>
        </fieldset>
        <Button id="reference-apply" variant="secondary" type="button">Подготовить план</Button>
      </fieldset>
    </details>
  );
}

function CellularEndpointFields({ name, title }) {
  const fieldId = (field) => `cellular-${name}-${field}`;
  return (
    <fieldset>
      <legend>{title}</legend>
      <label htmlFor={fieldId('address')}>Публичный IP-адрес</label>
      <TextInput id={fieldId('address')} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={45} />
      <label htmlFor={fieldId('hostname')}>Имя сервера для TLS</label>
      <TextInput id={fieldId('hostname')} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={253} />
      <label htmlFor={fieldId('port')}>TLS-порт</label>
      <TextInput id={fieldId('port')} inputMode="numeric" autoComplete="off" maxLength={5} />
      <label htmlFor={fieldId('path')}>Путь HTTPS</label>
      <TextInput id={fieldId('path')} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={128} />
      <label htmlFor={fieldId('pin')}>SHA-256 ключа сертификата (base64url, необязательно)</label>
      <TextInput id={fieldId('pin')} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={43} />
    </fieldset>
  );
}

function Drafts() {
  return (
    <PageSection
      hasBodyWrapper={false}
      aria-labelledby="draft-title"
      hidden
      className="workspace-page"
    >
      <Title headingLevel="h1" size="2xl" id="draft-title" tabIndex={-1}>
        Личный черновик конфигурации
      </Title>
      <p>
        Сохранение черновика не меняет VPN на устройствах. Для публикации нужны
        отдельные проверка и подтверждение.
      </p>
      <label htmlFor="draft-id">ID черновика</label>
      <TextInput id="draft-id" autoComplete="off" maxLength={128} />
      <Button id="open-draft" variant="secondary" isDisabled>
        Открыть черновик
      </Button>
      <Button id="new-draft" variant="secondary" isDisabled>
        Новый черновик
      </Button>
      <form id="draft-form">
        <label htmlFor="target-kind">Область правки</label>
        <Select id="target-kind">
          <option value="device">{'Устройство'}</option>
          <option value="user">{'Пользователь'}</option>
          <option value="group">{'Группа'}</option>
          <option value="template">{'Шаблон'}</option>
        </Select>
        <label htmlFor="target-id">ID адресата</label>
        <TextInput
          id="target-id"
          autoComplete="off"
          maxLength={128}
          isRequired
        />
        <p id="draft-version">Новый черновик</p>
        <label htmlFor="base-revision">Исходная версия конфигурации</label>
        <input
          id="base-revision"
          type="number"
          min="0"
          max="9007199254740991"
          defaultValue="0"
          required
        />
        <label htmlFor="base-hash">
          SHA-256 исходной версии (для версии 0 оставьте пустым)
        </label>
        <TextInput id="base-hash" autoComplete="off" maxLength={64} />
        <ReferencePlanInputs />
        <label htmlFor="plan">План сети, JSON</label>
        <TextArea
          resizeOrientation="vertical"
          id="plan"
          rows={22}
          maxLength={262144}
          spellCheck={false}
          autoComplete="off"
          isRequired
        ></TextArea>
        <fieldset id="home-proof" hidden disabled>
          <legend>Проверка домашнего Wi-Fi</legend>
          <p>Укажите TLS-узел, доступный только в домашней сети. Телефон проверяет сертификат через текущую Wi-Fi-сеть.</p>
          <label htmlFor="home-address">Локальный IP-адрес</label>
          <TextInput id="home-address" autoComplete="off" maxLength={45} />
          <label htmlFor="home-hostname">Имя узла в сертификате</label>
          <TextInput id="home-hostname" autoComplete="off" maxLength={253} />
          <label htmlFor="home-port">Порт TLS</label>
          <TextInput id="home-port" inputMode="numeric" autoComplete="off" maxLength={5} />
          <label htmlFor="home-pin">Отпечаток ключа сертификата (SHA-256, base64url)</label>
          <TextInput id="home-pin" autoComplete="off" maxLength={43} />
          <Button id="home-apply" type="button" variant="secondary">Записать узел в черновик</Button>
          <Button id="home-remove" type="button" variant="link">Удалить узел из черновика</Button>
          <div id="home-feedback" role="status" aria-live="polite"></div>
        </fieldset>
        <fieldset id="mode-selection" hidden disabled>
          <legend>Выбор режима сети</legend>
          <label htmlFor="mode-preferred">Режим по умолчанию</label>
          <Select id="mode-preferred">
            <option value="AUTO">Определять автоматически</option>
            <option value="HOME_WIFI">Домашний Wi-Fi</option>
            <option value="WIFI">Обычный Wi-Fi</option>
            <option value="CELLULAR_RESTRICTED">Мобильная сеть с белым списком</option>
            <option value="CELLULAR">Мобильная сеть</option>
          </Select>
          <fieldset>
            <legend>Пользователь может временно выбрать</legend>
            <label><input type="checkbox" id="mode-allow-HOME_WIFI" /> Домашний Wi-Fi</label>
            <label><input type="checkbox" id="mode-allow-WIFI" /> Обычный Wi-Fi</label>
            <label><input type="checkbox" id="mode-allow-CELLULAR_RESTRICTED" /> Мобильная сеть с белым списком</label>
            <label><input type="checkbox" id="mode-allow-CELLULAR" /> Мобильная сеть</label>
          </fieldset>
          <label htmlFor="mode-minutes">Максимальный срок выбора в минутах</label>
          <TextInput id="mode-minutes" inputMode="numeric" maxLength={4} />
          <Button id="mode-apply" type="button" variant="secondary">Записать режим в черновик</Button>
          <Button id="mode-remove" type="button" variant="link">Убрать назначение режима</Button>
          <div id="mode-feedback" role="status" aria-live="polite"></div>
        </fieldset>
        <fieldset id="cellular-detection" hidden disabled>
          <legend>Определение режима мобильной сети</legend>
          <details id="cellular-endpoints">
            <summary>Узлы проверки мобильной сети</summary>
            <p>Контрольный узел должен быть доступен и в ограниченной сети. Укажите два независимых узла сравнения. Все три пути HTTPS должны отвечать кодом 204.</p>
            <p>Сервер проверяет публичные адреса при сохранении черновика.</p>
            <CellularEndpointFields name="control" title="Контрольный узел" />
            <CellularEndpointFields name="comparison-1" title="Узел сравнения 1" />
            <CellularEndpointFields name="comparison-2" title="Узел сравнения 2" />
            <Button id="cellular-apply" type="button" variant="secondary">Записать проверки в черновик</Button>
            <Button id="cellular-remove" type="button" variant="link">Удалить проверки мобильной сети</Button>
            <div id="cellular-feedback" role="status" aria-live="polite"></div>
          </details>
        </fieldset>
        <fieldset id="mesh-path" hidden disabled>
          <legend>Подключение NetBird</legend>
          <p>Выбор прокси задаёт путь до NetBird. Соединение с пиром может быть прямым или через Relay.</p>
          <label htmlFor="mesh-mode">Путь до NetBird</label>
          <Select id="mesh-mode" aria-describedby="mesh-reserve-note">
            <option value="direct">Напрямую</option>
            <option value="restricted">Напрямую с резервом через VLESS</option>
            <option value="vless">Всегда через VLESS</option>
          </Select>
          <div id="mesh-direct">
            <label htmlFor="mesh-ice">Ожидание прямого соединения с пиром, с</label>
            <TextInput id="mesh-ice" type="text" inputMode="numeric" autoComplete="off" aria-describedby="mesh-ice-note" />
            <p id="mesh-ice-note">От 2 до 30 секунд. Оставьте поле пустым для стандартных 8 секунд.</p>
          </div>
          <div id="mesh-emergency" hidden>
            <label htmlFor="mesh-detour">Выход для VLESS</label>
            <Select id="mesh-detour" aria-describedby="mesh-detour-note" />
            <p id="mesh-detour-note">Выберите профиль, цепочку или балансер. Сервер проверит поддержку VLESS и TCP перед публикацией.</p>
          </div>
          <div id="mesh-reserve" hidden>
            <p id="mesh-reserve-note">Для уже подключённого устройства. При ограничениях в мобильной сети NetBird перейдёт на выбранный выход. Сначала настройте проверку мобильной сети и подтвердите поддержку резерва на телефоне.</p>
            <label htmlFor="mesh-return">Публичный IPv4 сервера управления NetBird</label>
            <TextInput id="mesh-return" type="text" autoComplete="off" maxLength={15} aria-describedby="mesh-return-note" />
            <p id="mesh-return-note">Разрешает проверку прямого HTTPS-соединения с этим адресом на порту 443. Укажите адрес, который соответствует DNS-имени сервера управления.</p>
          </div>
          <Button id="mesh-apply" type="button" variant="secondary">Записать путь NetBird в черновик</Button>
          <div id="mesh-feedback" role="status" aria-live="polite"></div>
        </fieldset>
        <div id="route-bounds" hidden>
          <Button id="route-bounds-preview" type="button" variant="secondary">
            Оценить число цепочек
          </Button>
          <div id="route-bounds-result" role="status" aria-live="polite"></div>
        </div>
        <fieldset id="route-check-editor" disabled>
          <legend>Проверки маршрутов</legend>
          <label htmlFor="route-check-path">Выход</label>
          <Select id="route-check-path"></Select>
          <label>
            <input id="route-check-required" type="checkbox" /> Обязательная
            проверка при применении
          </label>
          <label htmlFor="route-check-method">Способ проверки</label>
          <Select id="route-check-method">
            <option value="tcp">{'TCP'}</option>
            <option value="tls">{'TLS'}</option>
            <option value="https_204">{'HTTPS 204'}</option>
            <option value="https_status">{'Код ответа HTTPS'}</option>
            <option value="https_body">{'Содержимое ответа HTTPS'}</option>
            <option value="ssh_banner">{'SSH banner'}</option>
            <option value="https_exit_ip">{'IP выхода по HTTPS'}</option>
            <option value="https_exit_country">Страна выхода по HTTPS</option>
          </Select>
          <label htmlFor="route-check-target">Адрес проверки</label>
          <TextInput
            id="route-check-target"
            type="text"
            maxLength={2048}
            autoComplete="off"
            placeholder={'host:port или https://…'}
          />
          <div id="route-check-exit" hidden>
            <label htmlFor="route-check-ip">Ожидаемый IP выхода</label>
            <TextInput
              id="route-check-ip"
              type="text"
              maxLength={45}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div id="route-check-http" hidden>
            <label htmlFor="route-check-verb">Метод HTTP</label>
            <Select id="route-check-verb" defaultValue="HEAD">
              <option value="HEAD">HEAD</option>
              <option value="GET">GET</option>
            </Select>
            <label htmlFor="route-check-status">Ожидаемый код ответа</label>
            <TextInput id="route-check-status" type="number" min={200} max={599} step={1} defaultValue="200" />
          </div>
          <div id="route-check-content" hidden>
            <label htmlFor="route-check-digest">SHA-256 ожидаемого ответа</label>
            <TextInput id="route-check-digest" type="text" autoComplete="off"
              spellCheck={false} aria-describedby="route-check-content-help" />
            <p id="route-check-content-help">
              Укажите 64 шестнадцатеричных символа. Клиент проверит точное содержимое
              ответа на GET со статусом 200. Подходит постоянный ответ от 1 до 4096 байт без сжатия и перенаправлений.
            </p>
          </div>
          <div id="route-check-country" hidden>
            <label htmlFor="route-check-country-class">Расположение выхода</label>
            <Select id="route-check-country-class" defaultValue="">
              <option value="">Выберите расположение</option>
              <option value="RU">Россия</option>
              <option value="NON_RU">За пределами России</option>
            </Select>
            <p>Укажите корневой HTTPS-адрес сервиса, который возвращает IP и страну текущего подключения в JSON.</p>
          </div>
          <p id="route-profile-note" hidden>Этот маршрут использует профиль проверок.</p>
          <Button id="route-check-add" type="button" variant="secondary">
            Добавить проверку
          </Button>
          <ul id="route-check-list"></ul>
          <Button id="route-profile-open" type="button" variant="secondary" disabled>
            Настроить условия проверок
          </Button>
          <fieldset id="route-profile-editor" hidden>
            <legend>Условия выбранного выхода</legend>
            <label htmlFor="route-profile-mode">Как объединить проверки</label>
            <Select id="route-profile-mode">
              <option value="sequence">Последовательно по этапам</option>
              <option value="all">Все должны пройти</option>
              <option value="any">Достаточно одной</option>
              <option value="quorum">Минимум успешных проверок</option>
              <option value="custom">Свои условия в JSON</option>
            </Select>
            <div id="route-profile-threshold" hidden>
              <label htmlFor="route-profile-count">Минимум успешных</label>
              <input id="route-profile-count" type="number" min="1" max="4" step="1" defaultValue="1" />
            </div>
            <div id="route-profile-timing">
              <label htmlFor="route-profile-deadline">Общий тайм-аут, мс</label>
              <input id="route-profile-deadline" type="number" min="1" max="12000" />
              <p>Проверки TLS, IP и страны выхода обязательны при любом сочетании условий.</p>
            </div>
            <div id="route-profile-advanced" hidden>
              <label htmlFor="route-profile-json">Профиль проверок, JSON</label>
              <TextArea id="route-profile-json" rows={8} maxLength={24000} spellCheck={false} autoComplete="off" />
            </div>
            <div className="diagnostic-window-actions">
              <Button id="route-profile-preview" type="button" variant="secondary" aria-disabled="true" style={{whiteSpace:'normal',maxWidth:'100%'}}>
                Предпросмотр условий
              </Button>
              <Button id="route-profile-preview-cancel" type="button" variant="link" isDisabled style={{whiteSpace:'normal',maxWidth:'100%'}}>
                Отменить предпросмотр
              </Button>
            </div>
            <p id="route-profile-preview-notice" role="status" aria-atomic="true"></p>
            <section id="route-profile-preview-view" aria-label="Предпросмотр условий проверок" hidden>
              <p>Это условия плана. Для изменения черновика используйте «Применить условия к черновику».</p>
              <ul id="route-profile-preview-leaves" aria-label="Проверки плана" />
              <ol id="route-profile-preview-conditions" aria-label="Порядок и условия этапов" />
            </section>
            <Button id="route-profile-apply" type="button" variant="primary">
              Применить условия к черновику
            </Button>
            <Button id="route-profile-cancel" type="button" variant="link">Отмена</Button>
          </fieldset>
          <label>
            <input id="route-reserve-cooldown" type="checkbox" disabled />{' '}
            Откладывать фоновые проверки резервов после подтверждённых сбоев
          </label>
          <p>
            Настройка доступна для внутреннего маршрута по Wi-Fi. Без указания
            доли она действует для всех выбранных устройств, если все её
            поддерживают.
          </p>
          <div id="route-cooldown-rollout" hidden>
            <label htmlFor="route-rollout-id">Идентификатор раскатки</label>
            <TextInput
              id="route-rollout-id"
              autoComplete="off"
              maxLength={48}
            />
            <label htmlFor="route-rollout-share">
              Доля устройств вне контрольной группы, %
            </label>
            <input
              id="route-rollout-share"
              type="number"
              min="0"
              max="100"
              step={'0.01'}
            />
            <label htmlFor="route-rollout-control">
              Постоянная контрольная группа, %
            </label>
            <input
              id="route-rollout-control"
              type="number"
              min="0"
              max="100"
              step={'0.01'}
              aria-describedby="route-rollout-control-help"
            />
            <p id="route-rollout-control-help">
              Эта доля совместимых устройств останется на базовой версии даже при полной раскатке.
              Для общей контрольной группы укажите одинаковые идентификатор и долю.
            </p>
            <label>
              <input id="route-rollout-pause" type="checkbox" aria-describedby="route-rollout-pause-help" /> Приостановить выпуск настройки проверок
            </label>
            <p id="route-rollout-pause-help">
              После публикации устройства получат базовую версию. Доли групп сохранятся.
            </p>
            <Button id="route-rollout-save" type="button" variant="secondary">
              Применить настройку проверок к черновику
            </Button>
            <p>
              Сохраняйте идентификатор при изменении доли, чтобы не менять
              состав группы. 0% возвращает прежнее поведение после публикации
              новой версии.
            </p>
          </div>
          <label htmlFor="route-decision">Алгоритм переключения</label>
          <Select id="route-decision" disabled>
            <option value={''}>
              {'Базовый (2 подтверждения, интервал 30 с)'}
            </option>
            <option value="m4-confirmed-v1">
              {'Консервативный (3 подтверждения, интервал 60 с)'}
            </option>
          </Select>
          <div id="route-decision-rollout" hidden>
            <label htmlFor="program-revision">Версия правил переключения</label>
            <TextInput id="program-revision" type="number" min={1} max={Number.MAX_SAFE_INTEGER}
              aria-describedby="program-help" />
            <p id="program-help">Оставьте версию пустой, чтобы использовать встроенные пороги.</p>
            <label htmlFor="program-confirmations">Сколько проверок должны подтвердить сбой (3-6)</label>
            <TextInput id="program-confirmations" type="number" min={3} max={6} />
            <label htmlFor="program-interval">Минимальный интервал между переключениями, мс (60000-300000)</label>
            <TextInput id="program-interval" type="number" min={60000} max={300000} />
            <Button id="program-save" type="button" variant="secondary">Применить пороги к черновику</Button>
            <label htmlFor="route-decision-id">
              Идентификатор раскатки алгоритма
            </label>
            <TextInput
              id="route-decision-id"
              autoComplete="off"
              maxLength={48}
            />
            <label htmlFor="route-decision-share">
              Доля устройств вне контрольной группы, %
            </label>
            <input
              id="route-decision-share"
              type="number"
              min="0"
              max="100"
              step={'0.01'}
            />
            <label htmlFor="route-decision-control">
              Постоянная контрольная группа, %
            </label>
            <input
              id="route-decision-control"
              type="number"
              min="0"
              max="100"
              step={'0.01'}
              aria-describedby="route-decision-control-help"
            />
            <p id="route-decision-control-help">
              Эта доля совместимых устройств останется на базовой версии даже при полной раскатке.
              Для общей контрольной группы укажите одинаковые идентификатор и долю.
            </p>
            <label>
              <input id="route-decision-pause" type="checkbox" aria-describedby="route-decision-pause-help" /> Приостановить выпуск версии алгоритма
            </label>
            <p id="route-decision-pause-help">
              После публикации устройства получат базовую версию. Доли групп сохранятся.
            </p>
            <Button id="route-decision-save" type="button" variant="secondary">
              Применить настройку алгоритма к черновику
            </Button>
          </div>
          <div id="cohort-preview" hidden>
            <label htmlFor="cohort-device">ID устройства для предпросмотра группы</label>
            <TextInput id="cohort-device" autoComplete="off" maxLength={128}
              aria-describedby="cohort-help" />
            <p id="cohort-help">
              Расчёт по введённым долям для совместимого устройства. Выданную
              версию можно посмотреть в карточке устройства.
            </p>
            <Button id="cohort-run" type="button" variant="secondary">Проверить группу</Button>
            <div id="cohort-result" role="status" aria-live="polite" />
          </div>
        </fieldset>
        <p>
          Профили задаются ссылками sourceId/profileId. Ключи, пароли и
          состояние NetBird сюда не переносятся.
        </p>
        <Button id="save-draft" variant="primary" type="submit" isDisabled>
          Сохранить черновик
        </Button>
      </form>
      <details id="route-explanation" hidden>
        <summary>Как сработают правила черновика</summary>
        <p>Введите домен, IP-адрес или пакет приложения. Чтобы проверить результат DNS, укажите домен и полученный для него IP-адрес вместе. Панель не подключается к адресату и не хранит историю запросов.</p>
        <form id="route-explanation-form" autoComplete="off">
          <label htmlFor="explain-domain">Домен</label>
          <TextInput id="explain-domain" maxLength={254} spellCheck={false} autoCapitalize="none" autoComplete="off" />
          <label htmlFor="explain-address">IP-адрес назначения</label>
          <TextInput id="explain-address" maxLength={45} spellCheck={false} autoCapitalize="none" autoComplete="off" />
          <label htmlFor="explain-address-context">Что известно об адресе</label>
          <Select id="explain-address-context" disabled>
            <option value="">Обращение по IP или домен указан выше</option>
            <option value="unknown">Известен только IP, доменное имя недоступно</option>
          </Select>
          <label htmlFor="explain-application">Пакет приложения</label>
          <TextInput id="explain-application" maxLength={255} spellCheck={false} autoCapitalize="none" autoComplete="off" />
          <label htmlFor="explain-network">Транспорт</label>
          <Select id="explain-network"><option value="">Не указан</option><option value="tcp">TCP</option><option value="udp">UDP</option></Select>
          <label htmlFor="explain-port">Порт назначения</label>
          <TextInput id="explain-port" type="number" min={1} max={65535} />
          <label htmlFor="explain-dnsType">Тип DNS-запроса</label>
          <Select id="explain-dnsType">
            <option value="">Не указан</option>
            {['A','AAAA','CNAME','MX','TXT','PTR','SRV','HTTPS','SVCB','NS','SOA'].map(type => <option key={type} value={type}>{type}</option>)}
          </Select>
          <Button id="explain-run" variant="secondary" type="submit" isDisabled>Проверить правила</Button>
        </form>
        <div id="explain-result" role="status" aria-live="polite" />
      </details>
      <details id="route-replay">
        <summary>Симуляция выбора маршрута</summary>
        <p>
          Сравните исходное и пробное время действия измерений на одинаковых данных.
          Оставьте поле файла пустым для встроенных сценариев или выберите свой JSON-массив измерений.
        </p>
        <label htmlFor="route-replay-ttl">Пробное время действия измерения, мс</label>
        <input id="route-replay-ttl" type="number" min="1" max="600000" step="1" defaultValue="60000" />
        <label htmlFor="route-replay-file">Файл сценария (до 64 кадров, 255 КиБ)</label>
        <input id="route-replay-file" type="file" accept=".json,application/json" />
        <Button id="route-replay-run" type="button" variant="secondary" isDisabled>Сравнить решения</Button>
        <div id="route-replay-result" role="status" aria-live="polite"></div>
      </details>
    </PageSection>
  );
}

function Publication() {
  return (
    <PageSection
      hasBodyWrapper={false}
      className="workspace-page"
      aria-labelledby="layer-title"
      hidden
    >
      <Title headingLevel="h1" size="2xl" id="layer-title" tabIndex={-1}>
        Редактирование и публикация слоёв
      </Title>
      <p>
        Начните с конфигурации выбранного устройства или откройте сохранённый
        черновик. Предложение содержит все наследованные слои; меняйте только
        разрешённую область. Сервер проверяет ограничения, актуальность исходных
        версий и полный список затронутых устройств.
      </p>
      <Card id="layer-assignment" isCompact hidden style={{minWidth:0,overflowWrap:'anywhere'}}>
        <CardTitle component="h2">Сменить шаблон устройства</CardTitle>
        <CardBody>
          <p id="assignment-target"></p>
          <p id="assignment-source-help">
            Выберите устройство с подходящим утверждённым шаблоном. После выбора
            сохраните, проверьте и опубликуйте черновик.
          </p>
          <label htmlFor="assignment-source-choice">Из загруженных устройств</label>
          <Select id="assignment-source-choice" defaultValue="" disabled>
            <option value="">Выберите устройство</option>
          </Select>
          <p id="assignment-source-list-note" role="status" aria-atomic="true"></p>
          <label htmlFor="assignment-source-device">ID устройства с нужным шаблоном</label>
          <TextInput id="assignment-source-device" autoComplete="off" spellCheck={false}
            maxLength={64} aria-describedby="assignment-source-help" isDisabled />
          <div className="diagnostic-window-actions">
            <Button id="assignment-source-load" variant="secondary" isDisabled
              style={{whiteSpace:'normal',maxWidth:'100%'}}>Загрузить шаблон</Button>
            <Button id="assignment-source-cancel" variant="link" isDisabled
              style={{whiteSpace:'normal',maxWidth:'100%'}}>Отменить выбор</Button>
          </div>
          <p id="assignment-source-status" role="status" aria-atomic="true"></p>
          <section id="assignment-source-review" aria-label="Шаблон для назначения" tabIndex={-1} hidden>
            <DescriptionList isCompact>
              <DescriptionListGroup><DescriptionListTerm>Источник</DescriptionListTerm><DescriptionListDescription id="assignment-source-name" /></DescriptionListGroup>
              <DescriptionListGroup><DescriptionListTerm>Шаблон</DescriptionListTerm><DescriptionListDescription id="assignment-source-template" /></DescriptionListGroup>
            </DescriptionList>
            <p>Индивидуальные слои, режим сети и срок назначения адресата сохраняются.</p>
            <Button id="assignment-stage" variant="primary" isDisabled
              style={{whiteSpace:'normal',maxWidth:'100%'}}>Создать черновик назначения</Button>
          </section>
        </CardBody>
      </Card>
      <div id="layer-first-device" hidden>
        <p id="layer-first-recipient"></p>
        <a id="layer-first-plan" href="#draft-title">Открыть планы</a>
        <label htmlFor="layer-first-mode">Режим первой конфигурации</label>
        <Select id="layer-first-mode" defaultValue="wifi">
          <option value="home_wifi">Домашний Wi-Fi</option>
          <option value="wifi">Любой Wi-Fi</option>
          <option value="cellular_restricted">Ограниченная сотовая сеть</option>
          <option value="cellular">Сотовая сеть</option>
        </Select>
        <Button id="layer-first-from-plan" variant="secondary" isDisabled>
          Создать первый черновик из плана
        </Button>
      </div>
      <Button id="layer-from-device" variant="secondary" isDisabled>
        Править слой выбранного устройства
      </Button>
      <div id="layer-cellular-plan" hidden>
        <Button id="layer-from-cellular-plan" variant="secondary" isDisabled aria-describedby="layer-cellular-plan-help">
          Перенести проверки из сохранённого плана
        </Button>
        <p id="layer-cellular-plan-help">
          Сохраните план с проверками для выбранного устройства и его текущей исходной версией. Для переноса нужен собственный слой устройства.
        </p>
        <Button id="layer-from-mesh-plan" variant="secondary" isDisabled aria-describedby="layer-mesh-plan-help">
          Перенести только путь NetBird
        </Button>
        <p id="layer-mesh-plan-help">
          Сохраните план для текущей версии устройства. В его слое должны совпадать сеть, проверки мобильной сети, правила выбора, профили и привязка NetBird. Кнопка меняет только путь в редакторе слоя.
        </p>
      </div>
      <Card id="layer-profile-plan" isCompact hidden aria-labelledby="layer-profile-title">
        <CardTitle component="h2" id="layer-profile-title">Замена профиля</CardTitle>
        <CardBody>
          <p id="layer-profile-review" hidden></p>
          <p id="layer-profile-help">
            Сохраните в личном плане замену одного профиля во всех его выходах.
            Оба поля ссылки должны принадлежать слою этого устройства.
            После проверки откроется новый черновик. Устройство получит изменения после публикации.
          </p>
          <Button id="layer-from-profile-plan" variant="secondary" isDisabled aria-describedby="layer-profile-review layer-profile-help">
            Перенести замену профиля в слой
          </Button>
          <p id="layer-profile-status" role="status" aria-atomic="true"></p>
        </CardBody>
      </Card>
      <p id="layer-unsaved-hint" hidden>
        Сохраните текущий черновик или очистите поле предложения слоёв перед началом новой правки.
      </p>
      <Button id="layer-list" variant="secondary" isDisabled>
        Сохранённые черновики текущего адресата
      </Button>
      <label htmlFor="layer-saved">Сохранённая копия</label>
      <Select id="layer-saved" disabled></Select>
      <Button id="layer-open-saved" variant="secondary" isDisabled>
        Открыть выбранный черновик
      </Button>
      <p id="layer-list-status"></p>
      <label htmlFor="layer-id">ID личного черновика слоёв</label>
      <TextInput id="layer-id" maxLength={64} autoComplete="off" />
      <Button id="layer-load" variant="secondary" isDisabled>
        Открыть черновик слоёв
      </Button>
      <p id="layer-version">Черновик слоёв не открыт</p>
      <label htmlFor="layer-proposal">Переносимое предложение, JSON</label>
      <TextArea
        resizeOrientation="vertical"
        id="layer-proposal"
        rows={24}
        maxLength={262144}
        autoComplete="off"
        spellCheck={false}
      ></TextArea>
      <p>
        Нативные конфиги, ключи и пароли сюда не добавляйте. Сохранение не
        меняет устройства. Предварительная проверка компилирует маршруты на
        сервере, но не проверяет доступность сети с телефона.
      </p>
      <label>
        <input id="layer-discard-confirm" type="checkbox" disabled />{' '}
        Подтверждаю удаление сохранённого черновика. Несохранённый текст
        останется в редакторе.
      </label>
      <Button id="layer-discard" variant="danger" isDisabled>
        Удалить сохранённый черновик
      </Button>
      <Button id="layer-save" variant="primary" isDisabled>
        Сохранить черновик слоёв
      </Button>
      <Card id="layer-promotion" hidden aria-labelledby="promotion-title">
        <CardTitle component="h2" id="promotion-title">Перенос стратегии DNS</CardTitle>
        <CardBody>
          <p id="promotion-source"></p>
          <p>Переносится только стратегия DNS. Сервер проверит доступ ко всем получателям. Исходный черновик сохранится.</p>
          <label htmlFor="promotion-target">Куда перенести настройку</label>
          <Select id="promotion-target" disabled></Select>
          <Button id="promotion-prepare" type="button" variant="secondary" isDisabled>
            Проверить получателей
          </Button>
          <p id="promotion-status" role="status"></p>
          <div id="promotion-review" hidden>
            <ul id="promotion-effects" className="pf-v6-c-content"></ul>
            <p>Копия будет независимой. Перед публикацией потребуется отдельно проверить новый черновик на сервере.</p>
            <label>
              <input id="promotion-confirm" type="checkbox" disabled />{' '}
              Проверил получателей и изменения DNS
            </label>
            <Button id="promotion-copy" type="button" variant="primary" isDisabled>
              Создать отдельный черновик
            </Button>
          </div>
        </CardBody>
      </Card>
      <Button id="layer-preview" variant="secondary" isDisabled>
        Проверить предложение на сервере
      </Button>
      <Button id="layer-poll" variant="secondary" isDisabled>
        Проверить задание конфигурации
      </Button>
      <pre id="layer-job"></pre>
      <div id="layer-review" hidden>
        <h3>Проверенное предложение</h3>
        <div id="layer-impact" className="pf-v6-c-content"></div>
        <label>
          <input id="layer-confirm" type="checkbox" /> Проверил изменения и
          список затронутых устройств
        </label>
        <Button id="layer-publish" variant="primary" isDisabled>
          Опубликовать желаемую конфигурацию
        </Button>
      </div>
      <Button id="layer-compare" variant="secondary" isDisabled>
        Сравнить с текущей версией устройства
      </Button>
      <div id="layer-comparison" hidden>
        <h3>Исходная, локальная и текущая конфигурации</h3>
        <pre id="layer-diff"></pre>
        <ul id="layer-conflicts"></ul>
        <Button id="layer-merge" variant="secondary" isDisabled>
          Перенести результат сравнения в редактор
        </Button>
      </div>
      <p id="layer-result">
        Результат публикации не является подтверждением активации Android.
      </p>
      <Button id="layer-open-target" variant="secondary" isDisabled hidden
        aria-controls="inventory-view" style={{whiteSpace:'normal',maxWidth:'100%'}}>
        Проверить применение на устройстве
      </Button>
      <Card id="layer-rollout-coverage" hidden aria-labelledby="layer-rollout-title">
        <CardTitle>
          <Title headingLevel="h2" size="lg" id="layer-rollout-title">
            Покрытие выборки Wi-Fi
          </Title>
        </CardTitle>
        <CardBody>
          <label htmlFor="layer-rollout-build">Номер сборки Android</label>
          <TextInput id="layer-rollout-build" type="text" inputMode="numeric"
            maxLength={10} autoComplete="off" />
          <Button id="layer-rollout-load" type="button" variant="secondary" isDisabled>
            Загрузить наблюдения
          </Button>
          <p id="layer-rollout-status" role="status"></p>
          <div id="layer-rollout-report"></div>
        </CardBody>
      </Card>
    </PageSection>
  );
}

function Telemetry() {
  return (
    <PageSection
      hasBodyWrapper={false}
      className="workspace-page"
      aria-labelledby="telemetry-title"
      hidden
    >
      <Title headingLevel="h1" size="2xl" id="telemetry-title" tabIndex={-1}>
        Техническая телеметрия
      </Title>
      <p>
        Почасовая сводка по типу события, результату и режиму сети. Доступ
        выдаётся отдельно.
      </p>
      <form id="telemetry-form">
        <label htmlFor="telemetry-compare">
          <input id="telemetry-compare" type="checkbox" aria-controls="telemetry-baseline-fields" disabled />
          Сравнить с более ранним часом
        </label>
        <div className="telemetry-hours">
          <div id="telemetry-baseline-fields" hidden>
            <label htmlFor="telemetry-baseline">Базовый час (UTC)</label>
            <input id="telemetry-baseline" type="datetime-local" step="3600" required disabled />
          </div>
          <div>
            <label htmlFor="telemetry-hour">Начало часа (UTC)</label>
            <input id="telemetry-hour" type="datetime-local" step="3600" required disabled />
          </div>
          <Button id="load-telemetry" variant="primary" type="submit" isDisabled>
            <span id="telemetry-submit-label">Загрузить сводку</span>
          </Button>
        </div>
        <p id="telemetry-pair-help" hidden>
          Панель читает две сводки по очереди. Между запросами данные могут обновиться.
        </p>
      </form>
      <p id="telemetry-status" role="status"></p>
      <div id="telemetry-pair" hidden>
        <Card>
          <CardTitle>Сравнение часов</CardTitle>
          <CardBody>
            <p>
              Изменение рассчитано относительно базового часа. Прочерк означает, что данных нет.
              Число событий может отличаться от числа устройств. Время p95 указано в миллисекундах.
            </p>
            <div id="telemetry-pair-rows"></div>
          </CardBody>
        </Card>
      </div>
      <div id="telemetry-view" hidden>
        <div
          className="table-scroll"
          role="region"
          aria-label={'Таблица технической телеметрии'}
          tabIndex={0}
        >
          <table>
            <thead>
              <tr>
                <th scope="col">Событие</th>
                <th scope="col">Результат</th>
                <th scope="col">Режим</th>
                <th scope="col">Число событий</th>
                <th scope="col">События с замером</th>
                <th scope="col">Среднее время</th>
                <th scope="col">95-й процентиль</th>
                <th scope="col">Переключения по алгоритмам</th>
              </tr>
            </thead>
            <tbody id="telemetry-rows"></tbody>
          </table>
        </div>
        <p>
          Счётчики показывают только полученные события переключения. Количество
          устройств и доля успешных подключений здесь не измеряются.
        </p>
      </div>
    </PageSection>
  );
}
