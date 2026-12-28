/*
 * ExeScope — просмотр внутренностей PE-файлов (.exe, .dll, .sys) в браузере.
 * Файл не покидает компьютер: вся работа идёт локально в этой странице.
 */
(function () {
  'use strict';

  /* =====================================================================
   *  Часть 1. Разбор PE-файла
   * ===================================================================== */

  const utf8 = new TextDecoder('utf-8');
  const utf16le = new TextDecoder('utf-16le');
  let cp1251 = null;
  try { cp1251 = new TextDecoder('windows-1251'); } catch (e) { cp1251 = null; }

  const DIR_NAMES = [
    'Экспорт', 'Импорт', 'Ресурсы', 'Исключения', 'Сертификаты (подпись)',
    'Релокации', 'Отладочная информация', 'Архитектура', 'Global Ptr', 'TLS',
    'Конфигурация загрузки', 'Связанные импорты', 'IAT', 'Отложенные импорты',
    'CLR-заголовок (.NET)', 'Зарезервировано'
  ];

  const MACHINES = {
    0x0: 'Неизвестно', 0x14c: 'x86 (32 бита)', 0x162: 'MIPS R3000', 0x166: 'MIPS R4000',
    0x1a2: 'SH3', 0x1c0: 'ARM', 0x1c2: 'ARM Thumb', 0x1c4: 'ARM (Thumb-2)',
    0x1f0: 'PowerPC', 0x200: 'Intel Itanium', 0x8664: 'x64 (AMD64)', 0xaa64: 'ARM64',
    0xa641: 'ARM64EC', 0x5032: 'RISC-V 32', 0x5064: 'RISC-V 64'
  };

  const SUBSYSTEMS = {
    0: 'Неизвестно', 1: 'Native (драйвер)', 2: 'Windows GUI', 3: 'Windows Console (CUI)',
    5: 'OS/2 Console', 7: 'POSIX Console', 9: 'Windows CE', 10: 'EFI Application',
    11: 'EFI Boot Service Driver', 12: 'EFI Runtime Driver', 13: 'EFI ROM',
    14: 'Xbox', 16: 'Windows Boot Application'
  };

  const RES_TYPES = {
    1: 'Курсор', 2: 'Растровое изображение', 3: 'Значок', 4: 'Меню', 5: 'Диалог',
    6: 'Строковая таблица', 9: 'Таблица ускорителей', 10: 'RCDATA (данные)',
    11: 'Таблица сообщений', 12: 'Группа курсоров', 14: 'Группа значков',
    16: 'Сведения о версии', 17: 'Диалог (include)', 19: 'Plug and Play', 20: 'VXD',
    21: 'Анимированный курсор', 22: 'Анимированный значок', 23: 'HTML', 24: 'Манифест'
  };

  // API, которые часто встречаются в подозрительных программах.
  const SUSPICIOUS_APIS = {
    CreateRemoteThread: 'запуск кода в чужом процессе',
    CreateRemoteThreadEx: 'запуск кода в чужом процессе',
    WriteProcessMemory: 'запись в память чужого процесса',
    ReadProcessMemory: 'чтение памяти чужого процесса',
    VirtualAllocEx: 'выделение памяти в чужом процессе',
    VirtualProtectEx: 'смена защиты памяти в чужом процессе',
    NtUnmapViewOfSection: 'техника внедрения (process hollowing)',
    NtWriteVirtualMemory: 'запись в память чужого процесса',
    QueueUserAPC: 'внедрение кода через APC',
    SetWindowsHookExA: 'перехват событий ввода',
    SetWindowsHookExW: 'перехват событий ввода',
    GetAsyncKeyState: 'слежение за клавиатурой',
    GetKeyState: 'слежение за клавиатурой',
    WinExec: 'запуск программы',
    ShellExecuteA: 'запуск программы или файла',
    ShellExecuteW: 'запуск программы или файла',
    ShellExecuteExA: 'запуск программы или файла',
    ShellExecuteExW: 'запуск программы или файла',
    URLDownloadToFileA: 'скачивание файла из интернета',
    URLDownloadToFileW: 'скачивание файла из интернета',
    URLDownloadToCacheFileA: 'скачивание файла из интернета',
    InternetOpenA: 'работа с интернетом',
    InternetOpenW: 'работа с интернетом',
    InternetOpenUrlA: 'скачивание из интернета',
    InternetOpenUrlW: 'скачивание из интернета',
    InternetReadFile: 'скачивание данных из интернета',
    WSAStartup: 'работа с сетью',
    RegSetValueExA: 'изменение реестра (например, автозапуск)',
    RegSetValueExW: 'изменение реестра (например, автозапуск)',
    RegCreateKeyExA: 'создание ключей реестра',
    RegCreateKeyExW: 'создание ключей реестра',
    IsDebuggerPresent: 'проверка наличия отладчика',
    CheckRemoteDebuggerPresent: 'проверка наличия отладчика',
    NtQueryInformationProcess: 'проверка отладки процесса',
    OpenProcess: 'доступ к другому процессу',
    CreateProcessA: 'запуск другой программы',
    CreateProcessW: 'запуск другой программы',
    CryptEncrypt: 'шифрование данных',
    MiniDumpWriteDump: 'создание дампа памяти'
  };

  function readCString(bytes, off, maxLen) {
    maxLen = maxLen || 1024;
    if (off < 0 || off >= bytes.length) return '';
    let end = off;
    const lim = Math.min(bytes.length, off + maxLen);
    while (end < lim && bytes[end] !== 0) end++;
    return utf8.decode(bytes.subarray(off, end));
  }

  function readWString(bytes, off, units) {
    if (off < 0 || units <= 0 || off + units * 2 > bytes.length) return '';
    return utf16le.decode(bytes.subarray(off, off + units * 2));
  }

  function entropy(bytes) {
    const n = bytes.length;
    if (!n) return 0;
    const counts = new Uint32Array(256);
    for (let i = 0; i < n; i++) counts[bytes[i]]++;
    let e = 0;
    for (let i = 0; i < 256; i++) {
      const c = counts[i];
      if (c) { const p = c / n; e -= p * Math.log2(p); }
    }
    return e;
  }

  function sectionFlags(c) {
    const out = [];
    if (c & 0x00000020) out.push('Код');
    if (c & 0x00000040) out.push('Данные');
    if (c & 0x00000080) out.push('BSS');
    if (c & 0x20000000) out.push('Выполнение');
    if (c & 0x40000000) out.push('Чтение');
    if (c & 0x80000000) out.push('Запись');
    if (c & 0x02000000) out.push('Можно удалить');
    if (c & 0x04000000) out.push('Не кэшировать');
    return out;
  }

  function fileCharFlags(c) {
    const out = [];
    if (c & 0x0001) out.push('Релокации удалены');
    if (c & 0x0002) out.push('Исполняемый');
    if (c & 0x0020) out.push('Large address aware');
    if (c & 0x0100) out.push('32-битная машина');
    if (c & 0x0200) out.push('Отладочная информация удалена');
    if (c & 0x2000) out.push('DLL');
    return out;
  }

  function dllCharBadges(c) {
    const out = [];
    if (c & 0x0020) out.push('High entropy VA');
    if (c & 0x0040) out.push('ASLR');
    if (c & 0x0080) out.push('Force integrity');
    if (c & 0x0100) out.push('DEP / NX');
    if (c & 0x0200) out.push('No isolation');
    if (c & 0x0400) out.push('No SEH');
    if (c & 0x0800) out.push('No bind');
    if (c & 0x1000) out.push('AppContainer');
    if (c & 0x2000) out.push('WDM driver');
    if (c & 0x4000) out.push('CFG');
    if (c & 0x8000) out.push('Terminal Server aware');
    return out;
  }

  // Извлекаем читаемые строки: ASCII / windows-1251 и UTF-16LE.
  function extractStrings(bytes, limits) {
    const MAX = (limits && limits.max) || 3000;
    const MIN = (limits && limits.min) || 4;
    const ascii = [];
    const unicode = [];
    let asciiTruncated = false;
    let unicodeTruncated = false;

    // --- однобайтовые строки ---
    let start = -1;
    const isAscii = (b) => (b >= 0x20 && b <= 0x7e) || (cp1251 && b >= 0xc0);
    for (let i = 0; i <= bytes.length; i++) {
      const b = i < bytes.length ? bytes[i] : 0;
      if (isAscii(b)) {
        if (start < 0) start = i;
      } else {
        if (start >= 0 && i - start >= MIN) {
          const raw = bytes.subarray(start, i);
          const text = (cp1251 ? cp1251.decode(raw) : utf8.decode(raw)).trim();
          if (text.length >= MIN) {
            if (ascii.length >= MAX) asciiTruncated = true;
            else ascii.push({ offset: start, value: text });
          }
        }
        start = -1;
      }
    }

    // --- двухбайтовые строки UTF-16LE ---
    const isUnit = (c) =>
      (c >= 0x20 && c <= 0x7e) ||
      (c >= 0xa0 && c <= 0x24f) ||
      (c >= 0x400 && c <= 0x4ff) ||
      (c >= 0x2010 && c <= 0x2027) ||
      c === 0x2116 || c === 0x20ac || c === 0x2122;

    for (let parity = 0; parity < 2; parity++) {
      let s = -1;
      let i = parity;
      for (; i + 1 < bytes.length; i += 2) {
        const c = bytes[i] | (bytes[i + 1] << 8);
        if (isUnit(c)) {
          if (s < 0) s = i;
        } else {
          if (s >= 0) {
            const units = (i - s) / 2;
            if (units >= MIN) {
              const text = utf16le.decode(bytes.subarray(s, i)).trim();
              if (text.length >= MIN) {
                if (unicode.length >= MAX) unicodeTruncated = true;
                else unicode.push({ offset: s, value: text });
              }
            }
            s = -1;
          }
        }
      }
      if (s >= 0) {
        const endByte = s + Math.floor((bytes.length - s) / 2) * 2;
        const units = (endByte - s) / 2;
        if (units >= MIN) {
          const text = utf16le.decode(bytes.subarray(s, endByte)).trim();
          if (text.length >= MIN) {
            if (unicode.length >= MAX) unicodeTruncated = true;
            else unicode.push({ offset: s, value: text });
          }
        }
      }
    }

    return { ascii, unicode, asciiTruncated, unicodeTruncated };
  }

  function parsePE(buffer) {
    const bytes = new Uint8Array(buffer);
    const view = new DataView(buffer);
    const len = bytes.length;

    if (len < 64) throw new Error('Файл слишком маленький (' + len + ' байт). Это не исполняемый файл Windows.');
    if (bytes[0] !== 0x4d || bytes[1] !== 0x5a) {
      throw new Error('В начале файла нет сигнатуры MZ. Это не EXE или DLL для Windows.');
    }
    const peOff = view.getUint32(0x3c, true);
    if (peOff < 0x40 || peOff + 24 > len) {
      throw new Error('Ссылка на PE-заголовок (e_lfanew) указывает за пределы файла.');
    }
    if (bytes[peOff] !== 0x50 || bytes[peOff + 1] !== 0x45 || bytes[peOff + 2] !== 0 || bytes[peOff + 3] !== 0) {
      throw new Error('Нет сигнатуры PE. Возможно, это старая DOS-программа или файл повреждён.');
    }

    const coff = peOff + 4;
    const machineId = view.getUint16(coff, true);
    const numSectionsRaw = view.getUint16(coff + 2, true);
    const timestamp = view.getUint32(coff + 4, true);
    const optSize = view.getUint16(coff + 16, true);
    const characteristics = view.getUint16(coff + 18, true);
    const optOff = coff + 20;
    if (optSize < 2 || optOff + optSize > len) throw new Error('Необязательный заголовок PE повреждён.');
    const magic = view.getUint16(optOff, true);
    const is64 = magic === 0x20b;
    if (!is64 && magic !== 0x10b) {
      throw new Error('Неизвестный формат PE (magic 0x' + magic.toString(16).toUpperCase() + ').');
    }

    const info = {
      fileName: '', fileSize: len, sha256: '',
      format: is64 ? 'PE32+ (64 бита)' : 'PE32 (32 бита)', magic: magic,
      is64: is64, isDll: !!(characteristics & 0x2000), isDotNet: false, kind: 'EXE',
      machineId: machineId, machine: MACHINES[machineId] || ('Код 0x' + machineId.toString(16).toUpperCase()),
      subsystemId: 0, subsystem: '', timestamp: timestamp,
      majorLinker: 0, minorLinker: 0, entryPoint: 0, imageBase: 0n,
      sizeOfImage: 0, sizeOfHeaders: 0, checksum: 0,
      dllCharacteristics: 0, dllFlags: [], characteristics: characteristics, fileFlags: [],
      peOffset: peOff, hasRich: false,
      directories: [], sections: [], imports: [],
      exportName: '', exports: [], exportsTruncated: false,
      resources: [],
      overlay: { offset: 0, size: 0 },
      strings: { ascii: [], unicode: [], asciiTruncated: false, unicodeTruncated: false },
      findings: [], warnings: []
    };

    info.majorLinker = bytes[optOff + 2];
    info.minorLinker = bytes[optOff + 3];
    info.entryPoint = view.getUint32(optOff + 16, true);
    info.sizeOfImage = view.getUint32(optOff + 56, true);
    info.sizeOfHeaders = view.getUint32(optOff + 60, true) || 0x400;
    info.checksum = view.getUint32(optOff + 64, true);
    info.subsystemId = view.getUint16(optOff + 68, true);
    info.subsystem = SUBSYSTEMS[info.subsystemId] || ('Код ' + info.subsystemId);
    info.dllCharacteristics = view.getUint16(optOff + 70, true);
    info.dllFlags = dllCharBadges(info.dllCharacteristics);
    info.fileFlags = fileCharFlags(characteristics);

    let numRva, dirOff;
    if (is64) {
      info.imageBase = view.getBigUint64(optOff + 24, true);
      numRva = view.getUint32(optOff + 108, true);
      dirOff = optOff + 112;
    } else {
      info.imageBase = BigInt(view.getUint32(optOff + 28, true));
      numRva = view.getUint32(optOff + 92, true);
      dirOff = optOff + 96;
    }

    // Rich-заголовок между DOS-заголовком и PE-сигнатурой.
    const richPos = indexOfBytes(bytes, [0x52, 0x69, 0x63, 0x68], 0x40, Math.min(peOff, 0x1000));
    info.hasRich = richPos >= 0;

    // --- каталоги данных ---
    const maxDirs = Math.min(numRva, 16, Math.max(0, Math.floor((optOff + optSize - dirOff) / 8)));
    for (let i = 0; i < maxDirs; i++) {
      info.directories.push({
        index: i,
        name: DIR_NAMES[i] || ('Каталог ' + i),
        rva: view.getUint32(dirOff + i * 8, true),
        size: view.getUint32(dirOff + i * 8 + 4, true)
      });
    }
    const dir = (i) => info.directories[i] || { rva: 0, size: 0 };

    // --- секции ---
    const secOff = optOff + optSize;
    let numSections = numSectionsRaw;
    if (numSections > 96) {
      info.warnings.push('Слишком много секций: ' + numSections + '. Показаны первые 96.');
      numSections = 96;
    }
    for (let i = 0; i < numSections; i++) {
      const off = secOff + i * 40;
      if (off + 40 > len) { info.warnings.push('Таблица секций обрезана концом файла.'); break; }
      let nameEnd = off;
      while (nameEnd < off + 8 && bytes[nameEnd] !== 0) nameEnd++;
      const name = utf8.decode(bytes.subarray(off, nameEnd));
      const virtualSize = view.getUint32(off + 8, true);
      const virtualAddress = view.getUint32(off + 12, true);
      const sizeOfRawData = view.getUint32(off + 16, true);
      const pointerToRawData = view.getUint32(off + 20, true);
      const chars = view.getUint32(off + 36, true);
      const rawStart = Math.min(pointerToRawData, len);
      const rawEnd = Math.min(pointerToRawData + sizeOfRawData, len);
      const raw = rawEnd > rawStart ? bytes.subarray(rawStart, rawEnd) : new Uint8Array(0);
      info.sections.push({
        name: name || '(без имени)',
        virtualSize: virtualSize,
        virtualAddress: virtualAddress,
        sizeOfRawData: sizeOfRawData,
        pointerToRawData: pointerToRawData,
        characteristics: chars,
        flags: sectionFlags(chars),
        entropy: entropy(raw),
        rawEnd: pointerToRawData + sizeOfRawData
      });
      if (sizeOfRawData > 0 && pointerToRawData + sizeOfRawData > len) {
        info.warnings.push('Секция ' + (name || '(без имени)') + ' выходит за пределы файла.');
      }
    }

    function rvaToOffset(rva) {
      if (rva === 0) return -1;
      if (rva < info.sizeOfHeaders) return rva < len ? rva : -1;
      for (let i = 0; i < info.sections.length; i++) {
        const s = info.sections[i];
        const span = Math.max(s.virtualSize, s.sizeOfRawData);
        if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
          const delta = rva - s.virtualAddress;
          if (delta >= s.sizeOfRawData) return -1;
          const fo = s.pointerToRawData + delta;
          return fo < len ? fo : -1;
        }
      }
      return -1;
    }

    // --- импорт ---
    const importDir = dir(1);
    if (importDir.rva) {
      let off = rvaToOffset(importDir.rva);
      if (off < 0) {
        info.warnings.push('Не удалось прочитать таблицу импорта.');
      } else {
        for (let i = 0; i < 512; i++) {
          const d = off + i * 20;
          if (d + 20 > len) break;
          const oft = view.getUint32(d, true);
          const nameRva = view.getUint32(d + 12, true);
          const ft = view.getUint32(d + 16, true);
          if (oft === 0 && nameRva === 0 && ft === 0) break;
          const nameOff = rvaToOffset(nameRva);
          const dllName = nameOff >= 0 ? readCString(bytes, nameOff) : '(без имени)';
          const funcs = [];
          const thunkRva = oft || ft;
          const thunkOff = rvaToOffset(thunkRva);
          if (thunkOff >= 0) {
            const step = is64 ? 8 : 4;
            for (let j = 0; j < 4096; j++) {
              const t = thunkOff + j * step;
              if (t + step > len) break;
              if (is64) {
                const val = view.getBigUint64(t, true);
                if (val === 0n) break;
                if (val & 0x8000000000000000n) {
                  funcs.push({ name: '', ordinal: Number(val & 0xffffn) });
                } else {
                  const fo = rvaToOffset(Number(val & 0x7fffffffn));
                  funcs.push({ name: fo >= 0 ? readCString(bytes, fo + 2) : '(?)', ordinal: null });
                }
              } else {
                const val = view.getUint32(t, true);
                if (val === 0) break;
                if (val & 0x80000000) {
                  funcs.push({ name: '', ordinal: val & 0xffff });
                } else {
                  const fo = rvaToOffset(val);
                  funcs.push({ name: fo >= 0 ? readCString(bytes, fo + 2) : '(?)', ordinal: null });
                }
              }
            }
          } else if (thunkRva) {
            info.warnings.push('Таблица импорта для ' + dllName + ' не читается.');
          }
          info.imports.push({ dll: dllName, functions: funcs });
        }
      }
    }

    // --- экспорт ---
    const expDir = dir(0);
    if (expDir.rva && expDir.size) {
      const eo = rvaToOffset(expDir.rva);
      if (eo >= 0 && eo + 40 <= len) {
        const nameOff = rvaToOffset(view.getUint32(eo + 12, true));
        info.exportName = nameOff >= 0 ? readCString(bytes, nameOff) : '';
        const base = view.getUint32(eo + 16, true);
        let numFuncs = view.getUint32(eo + 20, true);
        let numNames = view.getUint32(eo + 24, true);
        if (numFuncs > 20000) { numFuncs = 20000; info.exportsTruncated = true; }
        if (numNames > 20000) numNames = 20000;
        const funcsOff = rvaToOffset(view.getUint32(eo + 28, true));
        const namesOff = rvaToOffset(view.getUint32(eo + 32, true));
        const ordsOff = rvaToOffset(view.getUint32(eo + 36, true));
        const namesByIndex = new Map();
        if (namesOff >= 0 && ordsOff >= 0) {
          for (let j = 0; j < numNames; j++) {
            const nOff = namesOff + j * 4;
            const oOff = ordsOff + j * 2;
            if (nOff + 4 > len || oOff + 2 > len) break;
            const nr = view.getUint32(nOff, true);
            const idx = view.getUint16(oOff, true);
            const nfo = rvaToOffset(nr);
            if (nfo >= 0) namesByIndex.set(idx, readCString(bytes, nfo));
          }
        }
        if (funcsOff >= 0) {
          for (let i = 0; i < numFuncs; i++) {
            const fo = funcsOff + i * 4;
            if (fo + 4 > len) break;
            const fr = view.getUint32(fo, true);
            if (fr === 0) continue;
            let forwarder = null;
            if (fr >= expDir.rva && fr < expDir.rva + expDir.size) {
              const foff = rvaToOffset(fr);
              if (foff >= 0) forwarder = readCString(bytes, foff);
            }
            info.exports.push({ ordinal: base + i, name: namesByIndex.get(i) || '', rva: fr, forwarder: forwarder });
          }
        }
      } else {
        info.warnings.push('Не удалось прочитать таблицу экспорта.');
      }
    }

    // --- ресурсы ---
    const resDir = dir(2);
    if (resDir.rva && resDir.size) {
      const resBase = rvaToOffset(resDir.rva);
      if (resBase >= 0) {
        const byType = new Map();
        const walk = (dirOff, level, typeLabel) => {
          if (dirOff < 0 || dirOff + 16 > len) return;
          const nNamed = view.getUint16(dirOff + 12, true);
          const nId = view.getUint16(dirOff + 14, true);
          const totalEntries = Math.min(nNamed + nId, 1024);
          for (let i = 0; i < totalEntries; i++) {
            const eOff = dirOff + 16 + i * 8;
            if (eOff + 8 > len) break;
            const nameField = view.getUint32(eOff, true);
            const offField = view.getUint32(eOff + 4, true);
            let label;
            if (nameField & 0x80000000) {
              const no = resBase + (nameField & 0x7fffffff);
              if (no >= 0 && no + 2 <= len) {
                const l = view.getUint16(no, true);
                label = readWString(bytes, no + 2, Math.min(l, 256));
              } else {
                label = '?';
              }
            } else {
              label = nameField;
            }
            if (offField & 0x80000000) {
              const sub = resBase + (offField & 0x7fffffff);
              if (level === 0) walk(sub, 1, label);
              else if (level === 1) walk(sub, 2, typeLabel);
            } else if (level === 2) {
              const dOff = resBase + offField;
              if (dOff + 16 <= len) {
                const size = view.getUint32(dOff + 4, true);
                let t = byType.get(typeLabel);
                if (!t) { t = { type: typeLabel, count: 0, size: 0 }; byType.set(typeLabel, t); }
                t.count++;
                t.size += size;
              }
            }
          }
        };
        walk(resBase, 0, '');
        info.resources = Array.from(byType.values());
      }
    }

    // --- данные после последней секции (overlay) ---
    let maxEnd = info.sizeOfHeaders;
    for (let i = 0; i < info.sections.length; i++) {
      const s = info.sections[i];
      if (s.sizeOfRawData > 0) maxEnd = Math.max(maxEnd, s.pointerToRawData + s.sizeOfRawData);
    }
    if (len > maxEnd) info.overlay = { offset: maxEnd, size: len - maxEnd };

    info.isDotNet = dir(14).rva > 0;
    info.kind = info.isDll ? 'DLL' : (info.subsystemId === 1 ? 'Нативный драйвер / EXE' : 'EXE');

    // --- строки ---
    info.strings = extractStrings(bytes, { min: 4, max: 3000 });

    // --- выводы ---
    info.findings = buildFindings(info);
    return info;
  }

  function indexOfBytes(bytes, pattern, from, to) {
    const end = Math.min(to || bytes.length, bytes.length) - pattern.length;
    for (let i = from || 0; i <= end; i++) {
      let ok = true;
      for (let j = 0; j < pattern.length; j++) {
        if (bytes[i + j] !== pattern[j]) { ok = false; break; }
      }
      if (ok) return i;
    }
    return -1;
  }

  function buildFindings(info) {
    const out = [];
    const secDir = info.directories[4];

    // Цифровая подпись
    if (secDir && secDir.size > 0) {
      out.push({ level: 'ok', title: 'Есть цифровая подпись', text: 'В файле найден блок сертификата (' + secDir.size + ' байт). Но подпись здесь не проверяется: действительность нужно проверять на Windows (свойства файла → Цифровые подписи).' });
    } else {
      out.push({ level: 'info', title: 'Цифровая подпись не найдена', text: 'У файла нет встроенной подписи издателя. Это часто бывает у небольших и самодельных программ, но подтвердить, кто выпустил файл, нельзя.' });
    }

    if (info.isDotNet) {
      out.push({ level: 'info', title: 'Управляемый код .NET', text: 'У файла есть заголовок CLR. Это программа для .NET (C#, VB.NET, F# или подобного).' });
    }

    // Нет импорта
    if (info.imports.length === 0) {
      out.push({ level: 'warn', title: 'Нет таблицы импорта', text: 'Программа не ссылается ни на одну системную библиотеку. Так часто бывает у упакованных или защищённых файлов.' });
    }

    // Подозрительные API
    const suspicious = new Map();
    for (let i = 0; i < info.imports.length; i++) {
      const funcs = info.imports[i].functions;
      for (let j = 0; j < funcs.length; j++) {
        const fn = funcs[j].name;
        if (fn && SUSPICIOUS_APIS[fn] && !suspicious.has(fn)) suspicious.set(fn, SUSPICIOUS_APIS[fn]);
      }
    }
    if (suspicious.size) {
      const names = Array.from(suspicious.keys());
      const shown = names.slice(0, 12);
      const rest = names.length - shown.length;
      const details = shown.map((n) => n + ' — ' + suspicious.get(n)).join('; ') + (rest > 0 ? '; и ещё ' + rest : '');
      out.push({ level: 'warn', title: 'API, часто встречающиеся в подозрительных программах (' + names.length + ')', text: details + '. Сами по себе эти функции не доказывают вред, но на них стоит обратить внимание.' });
    }

    // Высокая энтропия и RWX-секции
    const packed = [];
    const rwx = [];
    for (let i = 0; i < info.sections.length; i++) {
      const s = info.sections[i];
      if (s.entropy >= 7.2 && s.sizeOfRawData >= 4096) packed.push(s.name + ' (' + s.entropy.toFixed(2) + ')');
      if ((s.characteristics & 0x20000000) && (s.characteristics & 0x80000000)) rwx.push(s.name);
    }
    if (packed.length) {
      out.push({ level: 'warn', title: 'Высокая энтропия секций', text: 'Энтропия близка к случайной: ' + packed.join(', ') + '. Так выглядит упакованный, зашифрованный или сильно сжатый код. Для обычной программы это нехарактерно.' });
    }
    if (rwx.length) {
      out.push({ level: 'warn', title: 'Секции с записью и выполнением (RWX)', text: 'Секции ' + rwx.join(', ') + ' можно одновременно изменять и выполнять. Это небезопасно и часто встречается у упаковщиков и вредоносных программ.' });
    }

    // Overlay
    if (info.overlay.size > 0) {
      out.push({ level: 'info', title: 'Данные после последней секции: ' + info.overlay.size + ' байт', text: 'В конце файла есть блок вне секций. Обычно это цифровая подпись, данные установщика, архив или ресурсы программы.' });
    }

    // Дата сборки
    if (info.timestamp === 0) {
      out.push({ level: 'warn', title: 'Дата сборки не указана', text: 'Поле времени в заголовке равно нулю. Так бывает у воспроизводимых сборок или у файлов, собранных вручную.' });
    } else if (info.timestamp * 1000 > Date.now() + 86400000) {
      out.push({ level: 'info', title: 'Дата сборки в будущем', text: 'В заголовке указано время ' + new Date(info.timestamp * 1000).toLocaleString('ru-RU') + '. Иногда так бывает из-за часов пояса или подмены даты.' });
    }

    // Предупреждения разбора
    for (let i = 0; i < info.warnings.length; i++) {
      out.push({ level: 'warn', title: 'Замечание при чтении файла', text: info.warnings[i] });
    }

    return out;
  }

  // Экспортируем разбор для тестов (Node.js).
  globalThis.ExeScope = { parsePE: parsePE, extractStrings: extractStrings, SUSPICIOUS_APIS: SUSPICIOUS_APIS };

})();
