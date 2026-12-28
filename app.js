(function () {
  'use strict';

  const { parsePE, SUSPICIOUS_APIS } = globalThis.ExeScope;

  const RES_TYPES = {
    1: 'Курсор', 2: 'Растровое изображение', 3: 'Значок', 4: 'Меню', 5: 'Диалог',
    6: 'Строковая таблица', 9: 'Таблица ускорителей', 10: 'RCDATA (данные)',
    11: 'Таблица сообщений', 12: 'Группа курсоров', 14: 'Группа значков',
    16: 'Сведения о версии', 17: 'Диалог (include)', 19: 'Plug and Play', 20: 'VXD',
    21: 'Анимированный курсор', 22: 'Анимированный значок', 23: 'HTML', 24: 'Манифест'
  };

  /* =====================================================================
   *  Часть 2. Интерфейс
   * ===================================================================== */

  const $ = (id) => document.getElementById(id);
  const state = { info: null, tab: 'overview' };

  const fileInput = $('fileInput');
  const dropzone = $('dropzone');
  const errorBox = $('errorBox');
  const result = $('result');
  const fileBar = $('fileBar');
  const overview = $('overview');
  const tabsEl = $('tabs');
  const panel = $('panel');
  const newFileBtn = $('newFileBtn');

  /* ---------- маленькие помощники DOM ---------- */
  function appendAll(parent, kids) {
    for (let i = 0; i < kids.length; i++) {
      const kid = kids[i];
      if (kid === null || kid === undefined || kid === false) continue;
      if (Array.isArray(kid)) appendAll(parent, kid);
      else if (kid instanceof Node) parent.appendChild(kid);
      else parent.appendChild(document.createTextNode(String(kid)));
    }
  }

  function h(tag, props, ...kids) {
    const node = document.createElement(tag);
    if (props) {
      for (const k in props) {
        const v = props[k];
        if (v === null || v === undefined) continue;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = v;
        else if (k === 'hidden') node.hidden = !!v;
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, v);
      }
    }
    appendAll(node, kids);
    return node;
  }

  function fmtBytes(n) {
    if (n === null || n === undefined || !isFinite(n)) return '—';
    if (n < 1024) return n + ' Б';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' КБ';
    if (n < 1073741824) return (n / 1048576).toFixed(2) + ' МБ';
    return (n / 1073741824).toFixed(2) + ' ГБ';
  }

  function hex(n, pad) {
    const s = (n >>> 0).toString(16).toUpperCase();
    return '0x' + s.padStart(pad || 8, '0');
  }

  function hexBig(bi, pad) {
    return '0x' + bi.toString(16).toUpperCase().padStart(pad || 8, '0');
  }

  function fmtDate(ts) {
    if (!ts) return '—';
    const d = new Date(ts * 1000);
    if (isNaN(d.getTime())) return '—';
    return d.toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  async function sha256(buffer) {
    if (!(globalThis.crypto && globalThis.crypto.subtle)) return '';
    try {
      const digest = await globalThis.crypto.subtle.digest('SHA-256', buffer);
      return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch (e) {
      return '';
    }
  }

  /* ---------- загрузка файла ---------- */
  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.hidden = false;
  }

  async function handleFile(file) {
    errorBox.hidden = true;
    let buffer;
    try {
      buffer = await file.arrayBuffer();
    } catch (e) {
      showError('Не удалось прочитать файл: ' + (e && e.message ? e.message : e));
      return;
    }
    let info;
    try {
      info = parsePE(buffer);
    } catch (err) {
      result.hidden = true;
      dropzone.hidden = false;
      showError('Файл «' + file.name + '» (' + fmtBytes(file.size) + '): ' + err.message);
      return;
    }
    info.fileName = file.name;
    info.fileSize = file.size;
    info.sha256 = await sha256(buffer);
    state.info = info;
    state.tab = 'overview';
    dropzone.hidden = true;
    result.hidden = false;
    newFileBtn.hidden = false;
    renderAll();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  fileInput.addEventListener('change', () => {
    const f = fileInput.files && fileInput.files[0];
    if (f) handleFile(f);
    fileInput.value = '';
  });
  newFileBtn.addEventListener('click', () => fileInput.click());

  ['dragenter', 'dragover'].forEach((ev) => {
    document.addEventListener(ev, (e) => {
      e.preventDefault();
      if (!result.hidden) return;
      dropzone.classList.add('over');
    });
  });
  ['dragleave', 'dragend'].forEach((ev) => {
    document.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.remove('over');
    });
  });
  document.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('over');
    const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (f) handleFile(f);
  });

  /* ---------- отрисовка ---------- */
  const TABS = [
    { id: 'sections', label: 'Секции', count: (i) => i.sections.length },
    { id: 'imports', label: 'Импорт', count: (i) => i.imports.reduce((s, d) => s + d.functions.length, 0) },
    { id: 'exports', label: 'Экспорт', count: (i) => i.exports.length },
    { id: 'resources', label: 'Ресурсы', count: (i) => i.resources.reduce((s, r) => s + r.count, 0) },
    { id: 'strings', label: 'Строки', count: (i) => i.strings.ascii.length + i.strings.unicode.length },
    { id: 'headers', label: 'Каталоги и заголовки', count: null }
  ];

  function renderAll() {
    renderFileBar();
    renderOverview();
    renderTabs();
    renderPanel();
  }

  function renderFileBar() {
    const info = state.info;
    fileBar.replaceChildren();
    appendAll(fileBar, [
      h('span', { class: 'fname' }, info.fileName),
      h('span', { class: 'badge blue' }, info.kind),
      h('span', { class: 'badge gray' }, info.format),
      h('span', { class: 'meta' }, fmtBytes(info.fileSize)),
      info.sha256 ? h('span', { class: 'hash' }, h('b', null, 'SHA-256: '), info.sha256) : null
    ]);
  }

  function renderOverview() {
    const info = state.info;
    overview.replaceChildren();

    // Выводы
    if (info.findings.length) {
      const icons = { ok: '✓', warn: '!', info: 'i', bad: '✕' };
      overview.appendChild(h('div', { class: 'card' },
        h('h3', null, 'Выводы ', h('span', { class: 'count' }, '(' + info.findings.length + ')')),
        h('div', { class: 'findings' }, info.findings.map((f) =>
          h('div', { class: 'finding ' + f.level },
            h('div', { class: 'ic' }, icons[f.level] || 'i'),
            h('div', null,
              h('div', { class: 'ft' }, f.title),
              h('div', { class: 'fd' }, f.text)
            )
          )
        ))
      ));
    }

    // Сводка
    const kv = (k, v, mono) => h('div', { class: 'kv' },
      h('div', { class: 'k' }, k),
      h('div', { class: 'v' + (mono ? ' mono' : '') }, v)
    );

    const flags = [];
    if (info.dllFlags.indexOf('ASLR') >= 0) flags.push(h('span', { class: 'badge green' }, 'ASLR'));
    if (info.dllFlags.indexOf('DEP / NX') >= 0) flags.push(h('span', { class: 'badge green' }, 'DEP / NX'));
    if (info.dllFlags.indexOf('CFG') >= 0) flags.push(h('span', { class: 'badge green' }, 'CFG'));
    if (info.dllFlags.indexOf('Force integrity') >= 0) flags.push(h('span', { class: 'badge blue' }, 'Force integrity'));
    if (info.dllFlags.indexOf('AppContainer') >= 0) flags.push(h('span', { class: 'badge blue' }, 'AppContainer'));
    if (info.isDotNet) flags.push(h('span', { class: 'badge purple' }, '.NET'));
    if (info.hasRich) flags.push(h('span', { class: 'badge gray' }, 'Rich-заголовок'));
    if (!flags.length) flags.push(h('span', { class: 'muted' }, 'Не указаны'));

    const sigDir = info.directories[4];
    const hasSig = sigDir && sigDir.size > 0;

    overview.appendChild(h('div', { class: 'card' },
      h('h3', null, 'Кратко о файле'),
      h('div', { class: 'summary' },
        kv('Что это', info.kind + (info.isDll ? ' (библиотека)' : '')),
        kv('Формат', info.format),
        kv('Архитектура', info.machine),
        kv('Подсистема', info.subsystem),
        kv('Размер файла', fmtBytes(info.fileSize) + ' (' + info.fileSize.toLocaleString('ru-RU') + ' байт)'),
        kv('Дата сборки', fmtDate(info.timestamp)),
        kv('Точка входа (RVA)', hex(info.entryPoint), true),
        kv('Точка входа (VA)', hexBig(info.imageBase + BigInt(info.entryPoint), 12), true),
        kv('База загрузки (ImageBase)', hexBig(info.imageBase, 12), true),
        kv('Размер образа в памяти', fmtBytes(info.sizeOfImage)),
        kv('Компоновщик', info.majorLinker + '.' + info.minorLinker),
        kv('Контрольная сумма', hex(info.checksum), true),
        kv('Цифровая подпись', hasSig ? h('span', { class: 'badge green' }, 'есть блок сертификата') : h('span', { class: 'badge gray' }, 'нет')),
        h('div', { class: 'kv' }, h('div', { class: 'k' }, 'Защиты и признаки'), h('div', { class: 'badges' }, flags)),
        kv('Секций', String(info.sections.length)),
        kv('Библиотек в импорте', String(info.imports.length))
      )
    ));
  }

  function renderTabs() {
    const info = state.info;
    tabsEl.replaceChildren();
    const all = [{ id: 'overview', label: 'Обзор', count: null }].concat(TABS);
    all.forEach((t) => {
      const n = t.count ? t.count(info) : null;
      const btn = h('button', {
        class: 'tab' + (state.tab === t.id ? ' active' : ''),
        type: 'button',
        onclick: () => { state.tab = t.id; renderTabs(); renderPanel(); }
      }, t.label, n !== null ? h('span', { class: 'n' }, String(n)) : null);
      tabsEl.appendChild(btn);
    });
  }

  function renderPanel() {
    const info = state.info;
    panel.replaceChildren();
    if (state.tab === 'overview') {
      panel.hidden = true;
      overview.hidden = false;
      return;
    }
    overview.hidden = true;
    panel.hidden = false;
    if (state.tab === 'sections') panel.appendChild(renderSections(info));
    else if (state.tab === 'imports') panel.appendChild(renderImports(info));
    else if (state.tab === 'exports') panel.appendChild(renderExports(info));
    else if (state.tab === 'resources') panel.appendChild(renderResources(info));
    else if (state.tab === 'strings') panel.appendChild(renderStrings(info));
    else if (state.tab === 'headers') panel.appendChild(renderHeaders(info));
  }

  function entColor(e) {
    if (e >= 7.2) return '#f85149';
    if (e >= 6.5) return '#d29922';
    return '#3fb950';
  }

  function renderSections(info) {
    if (!info.sections.length) return h('div', { class: 'empty' }, 'В файле не найдено ни одной секции.');
    const rows = info.sections.map((s, i) => {
      const flags = s.flags.map((f) => {
        let cls = 'gray';
        if (f === 'Выполнение') cls = 'red';
        else if (f === 'Запись') cls = 'yellow';
        else if (f === 'Чтение' || f === 'Код') cls = 'blue';
        return h('span', { class: 'badge ' + cls }, f);
      });
      const e = s.entropy;
      return [
        String(i + 1),
        h('span', { class: 'mono' }, s.name),
        hex(s.virtualAddress),
        fmtBytes(s.virtualSize) + ' (' + hex(s.virtualSize) + ')',
        hex(s.pointerToRawData),
        fmtBytes(s.sizeOfRawData) + ' (' + hex(s.sizeOfRawData) + ')',
        h('div', { class: 'ent' },
          h('div', { class: 'ent-bar' }, h('i', { style: 'width:' + Math.min(100, e / 8 * 100).toFixed(0) + '%;background:' + entColor(e) })),
          h('span', null, e.toFixed(2))
        ),
        h('div', { class: 'flags' }, flags)
      ];
    });
    return h('div', { class: 'stack' },
      h('div', { class: 'muted' }, 'Энтропия показывает, насколько данные в секции похожи на случайные. Значение выше 7,2 часто указывает на упаковку или шифрование.'),
      buildTable(
        [{ label: '#' }, { label: 'Имя' }, { label: 'RVA' }, { label: 'Вирт. размер' }, { label: 'Смещение в файле' }, { label: 'Размер в файле' }, { label: 'Энтропия' }, { label: 'Флаги' }],
        rows
      )
    );
  }

  function buildTable(cols, rows, opts) {
    const table = h('table', null,
      h('thead', null, h('tr', null, cols.map((c) => h('th', { class: c.num ? 'num' : null }, c.label)))),
      h('tbody', null, rows.map((r) => h('tr', opts && opts.rowAttrs ? opts.rowAttrs(r) : null, r.map((cell, i) => {
        const td = h('td', { class: (cols[i] && cols[i].num ? 'num ' : '') + (cols[i] && cols[i].mono ? 'mono' : '') });
        appendAll(td, [cell]);
        return td;
      }))))
    );
    return h('div', { class: 'table-wrap' }, table);
  }

  function renderImports(info) {
    if (!info.imports.length) {
      return h('div', { class: 'empty' }, 'Таблицы импорта нет. Программа не использует функции из других DLL. Для обычных программ это редкость: часто так бывает у упакованных файлов.');
    }
    const wrap = h('div', { class: 'stack' });
    const search = h('input', { type: 'search', placeholder: 'Поиск по DLL или функции...', 'aria-label': 'Поиск по импорту' });
    const stat = h('span', { class: 'stat' });

    const cards = info.imports.map((imp) => {
      const items = imp.functions.map((f) => {
        const susp = f.name && SUSPICIOUS_APIS[f.name];
        const label = f.name || ('#' + f.ordinal);
        const node = h('span', {
          class: 'fn' + (f.name ? '' : ' ord') + (susp ? ' susp' : ''),
          title: susp ? ('Часто встречается в подозрительных программах: ' + susp) : null,
          'data-search': label.toLowerCase()
        }, label);
        return node;
      });
      const card = h('div', { class: 'dll-card' },
        h('div', { class: 'dll-head' },
          h('span', { class: 'dll-name' }, imp.dll),
          h('span', { class: 'badge gray' }, imp.functions.length + ' функц.')
        ),
        h('div', { class: 'fn-list' }, items)
      );
      card.dataset.dll = imp.dll.toLowerCase();
      return { card: card, items: items, name: imp.dll };
    });

    function applyFilter() {
      const q = search.value.trim().toLowerCase();
      let shown = 0;
      const total = info.imports.reduce((s, d) => s + d.functions.length, 0);
      cards.forEach((c) => {
        const dllHit = !q || c.name.toLowerCase().indexOf(q) >= 0;
        let visible = 0;
        c.items.forEach((node) => {
          const hit = dllHit || node.dataset.search.indexOf(q) >= 0;
          node.hidden = !hit;
          if (hit) visible++;
        });
        c.card.hidden = visible === 0;
        shown += visible;
      });
      stat.textContent = q ? ('Найдено функций: ' + shown + ' из ' + total) : ('Всего функций: ' + total + ' в ' + info.imports.length + ' библиотеках');
    }
    search.addEventListener('input', applyFilter);

    wrap.appendChild(h('div', { class: 'toolbar' }, search, stat));
    wrap.appendChild(h('div', { class: 'dll-list' }, cards.map((c) => c.card)));
    applyFilter();
    return wrap;
  }

  function renderExports(info) {
    if (!info.exports.length) {
      return h('div', { class: 'empty' }, 'Экспортируемых функций нет. Обычно так у обычных EXE-программ. Экспорт бывает у DLL.');
    }
    const LIMIT = 1000;
    const shown = info.exports.slice(0, LIMIT);
    const rows = shown.map((f) => [
      String(f.ordinal),
      f.name || h('span', { class: 'muted' }, '(без имени)'),
      hex(f.rva),
      f.forwarder ? h('span', { class: 'badge yellow' }, 'перенаправление → ' + f.forwarder) : '—'
    ]);
    const notes = [];
    if (info.exportName) notes.push('Имя модуля: ' + info.exportName + '.');
    if (info.exports.length > LIMIT) notes.push('Показаны первые ' + LIMIT + ' из ' + info.exports.length + '.');
    if (info.exportsTruncated) notes.push('Список экспорта очень большой и был сокращён при чтении.');
    return h('div', { class: 'stack' },
      notes.length ? h('div', { class: 'muted' }, notes.join(' ')) : null,
      buildTable(
        [{ label: 'Ординал', num: true }, { label: 'Имя функции' }, { label: 'RVA', mono: true }, { label: 'Перенаправление' }],
        rows
      )
    );
  }

  function resLabel(type) {
    if (typeof type === 'number') return RES_TYPES[type] || ('Тип ' + type);
    return type || 'Без имени';
  }

  function renderResources(info) {
    if (!info.resources.length) return h('div', { class: 'empty' }, 'Встроенных ресурсов нет.');
    const sorted = info.resources.slice().sort((a, b) => b.size - a.size);
    const rows = sorted.map((r) => [
      resLabel(r.type),
      String(r.count),
      fmtBytes(r.size)
    ]);
    return buildTable(
      [{ label: 'Тип ресурса' }, { label: 'Количество', num: true }, { label: 'Общий размер', num: true }],
      rows
    );
  }

  function renderStrings(info) {
    const all = [];
    info.strings.ascii.forEach((s) => all.push({ kind: 'ascii', offset: s.offset, value: s.value }));
    info.strings.unicode.forEach((s) => all.push({ kind: 'unicode', offset: s.offset, value: s.value }));
    if (!all.length) return h('div', { class: 'empty' }, 'Читаемых строк длиной от 4 символов не найдено.');

    const search = h('input', { type: 'search', placeholder: 'Поиск по строкам...', 'aria-label': 'Поиск по строкам' });
    const stat = h('span', { class: 'stat' });
    let mode = 'all';

    const seg = h('div', { class: 'seg' });
    const modes = [['all', 'Все'], ['ascii', 'ASCII'], ['unicode', 'Unicode']];
    const modeBtns = modes.map(([id, label]) => {
      const b = h('button', { type: 'button', class: id === mode ? 'active' : '' }, label);
      b.addEventListener('click', () => {
        mode = id;
        modeBtns.forEach((x) => x.classList.remove('active'));
        b.classList.add('active');
        applyFilter();
      });
      seg.appendChild(b);
      return b;
    });

    const rows = all.map((s) => {
      const tr = h('tr', null,
        h('td', { class: 'mono' }, hex(s.offset)),
        h('td', null, s.kind === 'ascii' ? 'ASCII' : 'Unicode'),
        h('td', { class: 'string-cell' }, s.value)
      );
      tr.dataset.kind = s.kind;
      tr.dataset.search = s.value.toLowerCase();
      return tr;
    });
    const tbody = h('tbody', null, rows);
    const table = h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Смещение'), h('th', null, 'Кодировка'), h('th', null, 'Строка'))),
      tbody
    );

    function applyFilter() {
      const q = search.value.trim().toLowerCase();
      let shown = 0;
      for (let i = 0; i < rows.length; i++) {
        const tr = rows[i];
        const okKind = mode === 'all' || tr.dataset.kind === mode;
        const okText = !q || tr.dataset.search.indexOf(q) >= 0;
        const show = okKind && okText;
        tr.hidden = !show;
        if (show) shown++;
      }
      stat.textContent = 'Показано ' + shown + ' из ' + rows.length;
    }
    search.addEventListener('input', applyFilter);

    const notes = [];
    if (info.strings.asciiTruncated || info.strings.unicodeTruncated) {
      notes.push('Строк очень много: для каждого вида показаны первые ' + 3000 + '. Используйте поиск.');
    }

    const wrap = h('div', { class: 'stack' },
      h('div', { class: 'muted' }, 'Строки вытащены из всего файла: код, данные, ресурсы. Много мусора — нормально. Ищите осмысленные фразы, адреса сайтов, пути и сообщения.'),
      notes.length ? h('div', { class: 'muted' }, notes.join(' ')) : null,
      h('div', { class: 'toolbar' }, search, seg, stat),
      h('div', { class: 'table-wrap' }, table)
    );
    applyFilter();
    return wrap;
  }

  function renderHeaders(info) {
    const dirRows = info.directories.map((d) => [
      String(d.index),
      d.name,
      d.rva ? hex(d.rva) : '—',
      d.size ? fmtBytes(d.size) + ' (' + hex(d.size) + ')' : '—'
    ]);

    const kv = (k, v, mono) => h('div', { class: 'kv' },
      h('div', { class: 'k' }, k),
      h('div', { class: 'v' + (mono ? ' mono' : '') }, v)
    );

    return h('div', { class: 'stack' },
      h('div', { class: 'card' },
        h('h3', null, 'Заголовки'),
        h('div', { class: 'summary' },
          kv('DOS-сигнатура', 'MZ', true),
          kv('Смещение PE-заголовка', hex(info.peOffset), true),
          kv('PE-сигнатура', 'PE\\0\\0', true),
          kv('Magic', hex(info.magic, 4), true),
          kv('Код машины', hex(info.machineId, 4) + ' — ' + info.machine, false),
          kv('Характеристики файла', hex(info.characteristics, 4), true),
          kv('Флаги файла', info.fileFlags.length ? info.fileFlags.join(', ') : '—'),
          kv('DllCharacteristics', hex(info.dllCharacteristics, 4), true),
          kv('Флаги DLL', info.dllFlags.length ? info.dllFlags.join(', ') : '—'),
          kv('Размер заголовков', fmtBytes(info.sizeOfHeaders)),
          kv('Rich-заголовок', info.hasRich ? 'есть' : 'нет')
        )
      ),
      h('div', { class: 'card' },
        h('h3', null, 'Каталоги данных ', h('span', { class: 'count' }, '(' + info.directories.length + ')')),
        dirRows.length
          ? buildTable([{ label: '#' }, { label: 'Каталог' }, { label: 'RVA / смещение' }, { label: 'Размер' }], dirRows)
          : h('div', { class: 'empty' }, 'Каталоги данных отсутствуют.')
      ),
      h('div', { class: 'card' },
        h('h3', null, 'Итоговые данные'),
        h('div', { class: 'summary' },
          kv('Размер файла', fmtBytes(info.fileSize)),
          kv('Данные после секций (overlay)', info.overlay.size ? (fmtBytes(info.overlay.size) + ' со смещения ' + hex(info.overlay.offset)) : 'нет'),
          kv('Экспортируемое имя', info.exportName || '—'),
          kv('SHA-256', info.sha256 || 'недоступно в этом браузере', true)
        )
      )
    );
  }
})();
