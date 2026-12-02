#!/usr/bin/python3

LANG = "ru"  # Язык по умолчанию: "ru" или "en"

TEXTS = {
    "ru": {
        "title": "=== Анализатор ключей пакетов ===",
        "help": """
--- Справка по командам ---
Форматы добавления данных:
  ik out           -> точная пара (пример: 209 0x1af)
  u out            -> неизвестный пакет для фильтра (пример: u 0x1b5)
  u ~ik out        -> примерный ik +-15 (пример: u ~150 0x1b5)
  u min-max out    -> диапазон ik (пример: u 145-155 0x1b5)
Управление:
  run              -> запустить расчет
  list             -> показать текущие списки
  a <val|none>     -> зафиксировать A (пример: a 0xd0 или a none)
  clear            -> очистить все списки
  lang <ru|en>     -> переключить язык (русский / english)
  help / ?         -> показать эту справку
  exit             -> выход
""",
        "empty_pairs": "\n[!] Список точных пар пуст. Добавьте хотя бы одну пару.",
        "res_header": "\n--- Результат: {nmax} / {total} совпадений ---",
        "trying_ids": "\nПоиск возможных ID для неизвестных пакетов:",
        "for_crid": "\tДля 0x{crid:03X} ({cond}):",
        "cond_range": "диапазон {a}..{b}",
        "cond_valid": "валидный ID < {max_id}",
        "weights_header": "\nВеса для найденных формул:",
        "cleared": "[+] Списки очищены.",
        "a_reset": "[+] A сброшен (перебор 0xC0..0xE0).",
        "a_set": "[+] A зафиксирован: {val}",
        "add_filter": "[+] Добавлен фильтр: {val}",
        "add_approx": "[+] Добавлен unknown: ~{ik} -> {val}",
        "add_range": "[+] Добавлен unknown: [{low}..{high}] -> {val}",
        "add_pair": "[+] Добавлена пара: ({ik}, {ok})",
        "err_hint": "[!] Неверный формат подсказки.",
        "err_u_args": "[!] Неверное количество аргументов для 'u'.",
        "err_cmd": "[!] Неизвестная команда.",
        "err_parse": "[!] Ошибка парсинга числа.",
        "lang_changed": "[+] Язык переключен на русский.",
        "exit": "\nВыход."
    },
    "en": {
        "title": "=== Packet Key Analyzer ===",
        "help": """
--- Command Help ---
Data input formats:
  ik out           -> exact pair (example: 209 0x1af)
  u out            -> unknown packet for filtering (example: u 0x1b5)
  u ~ik out        -> approximate ik +-15 (example: u ~150 0x1b5)
  u min-max out    -> ik range (example: u 145-155 0x1b5)
Controls:
  run              -> run calculation
  list             -> show current lists
  a <val|none>     -> lock A value (example: a 0xd0 or a none)
  clear            -> clear all lists
  lang <ru|en>     -> switch language (russian / english)
  help / ?         -> show this help
  exit             -> exit
""",
        "empty_pairs": "\n[!] Exact pairs list is empty. Add at least one pair.",
        "res_header": "\n--- Result: {nmax} / {total} matches ---",
        "trying_ids": "\nTrying to find correct IDs for unknown packets:",
        "for_crid": "\tFor 0x{crid:03X} ({cond}):",
        "cond_range": "range {a}..{b}",
        "cond_valid": "valid ID < {max_id}",
        "weights_header": "\nWeights for formulas:",
        "cleared": "[+] Lists cleared.",
        "a_reset": "[+] A reset (bruteforcing 0xC0..0xE0).",
        "a_set": "[+] A locked to: {val}",
        "add_filter": "[+] Added filter: {val}",
        "add_approx": "[+] Added unknown: ~{ik} -> {val}",
        "add_range": "[+] Added unknown: [{low}..{high}] -> {val}",
        "add_pair": "[+] Added pair: ({ik}, {ok})",
        "err_hint": "[!] Invalid hint format.",
        "err_u_args": "[!] Invalid number of arguments for 'u'.",
        "err_cmd": "[!] Unknown command.",
        "err_parse": "[!] Number parsing error.",
        "lang_changed": "[+] Language switched to English.",
        "exit": "\nExiting."
    }
}

def tr(key, **kwargs):
    return TEXTS[LANG][key].format(**kwargs)

def parse_num(val_str):
    val_str = val_str.strip().lower()
    if val_str.startswith("0x"):
        return int(val_str, 16)
    if any(c in val_str for c in "abcdef"):
        return int(val_str, 16)
    return int(val_str, 10)

def analyze_packets_u16(pairs, unknown, fixed_A=None, max_packet_id=360):
    if not pairs:
        print(tr("empty_pairs"))
        return

    mask = 0xFFFF
    known_ik_to_ok = {ik: ok for ik, ok in pairs}
    
    srt = []
    nmax = 0
    R = (fixed_A,) if fixed_A is not None else range(0xC0, 0xE1)

    for A in R:
        for B in range(0x80, 0x100):
            possible_C = set()
            for ik, ok in pairs:
                val = (((ik + A) & mask) ^ B) + 0xC
                c_cand = (val & mask) ^ (ok & mask)
                if 0x80 <= c_cand <= 0xFF:
                    possible_C.add(c_cand)
            
            for C in possible_C:
                klkt = 0
                for ik, ok in pairs:
                    compu = (((((ik + A) & mask) ^ B) + 0xC) ^ C) & mask
                    if compu == (ok & mask):
                        klkt += 1
                
                if klkt >= 1:
                    formula_str = f"(((K + {A:02X}) ^ {B:02X}) + 0xC) ^ {C:02X}"
                    srt.append((klkt, formula_str, (A, B, C)))
                
                if nmax < klkt:
                    nmax = klkt

    maxl = []
    print(tr("res_header", nmax=nmax, total=len(pairs)))
    for n, s, t in srt:
        if n == nmax:
            print(s)
            maxl.append(t)

    if len(unknown) > 0 and len(maxl) > 0:
        print(tr("trying_ids"))
        wei = {i: 0 for i in range(len(maxl))}
        
        for i, item in enumerate(unknown):
            a, b = 0, max_packet_id
            is_hinted = False
            
            if isinstance(item, tuple):
                tpl, crid = item[0], item[1]
                is_hinted = True
                if isinstance(tpl, tuple):
                    a, b = tpl[0], tpl[1] + 1
                else:
                    a, b = max(0, tpl - 0xF), tpl + 0xF + 1
            else:
                crid = item
                
            cond_str = tr("cond_range", a=a, b=b-1) if is_hinted else tr("cond_valid", max_id=max_packet_id)
            print(tr("for_crid", crid=crid, cond=cond_str))
            
            for p, (A, B, C) in enumerate(maxl):
                step1 = ((crid ^ C) - 0xC) & mask
                did = ((step1 ^ B) - A) & mask
                
                if did in range(a, b):
                    if did in known_ik_to_ok and known_ik_to_ok[did] != crid:
                        continue
                    wei[p] += 1
                    print(f"\t\t {did:d} (0x{did:03X}) --> (((K + {A:02X}) ^ {B:02X}) + 0xC) ^ {C:02X}")

        print(tr("weights_header"))
        for idx, weight in sorted(wei.items(), key=lambda x: x[1], reverse=True):
            A, B, C = maxl[idx]
            print(f"\t {weight:d}/{len(unknown)}   (((K + {A:02X}) ^ {B:02X}) + 0xC) ^ {C:02X}")

def main():
    global LANG
    pairs = [
        (0, 0xDE), (2, 0xDC), (3, 0xDD),
        (4, 0xC2), (6, 0xC0), (8, 0xC6)
    ]
    unknown = []
    fixed_A = None
    max_id = 360

    print(tr("title"))
    print(tr("help"))

    while True:
        try:
            raw = input(">> ").strip()
            if not raw:
                print(tr("help"))
                continue

            parts = raw.split()
            cmd = parts[0].lower()

            if cmd == "exit":
                break
            elif cmd in ("help", "?"):
                print(tr("help"))
            elif cmd == "lang" and len(parts) == 2 and parts[1].lower() in ("ru", "en"):
                LANG = parts[1].lower()
                print(tr("lang_changed"))
            elif cmd == "run":
                analyze_packets_u16(pairs, unknown, fixed_A, max_id)
            elif cmd == "clear":
                pairs.clear()
                unknown.clear()
                print(tr("cleared"))
            elif cmd == "list":
                print(f"Fixed A: {hex(fixed_A) if fixed_A is not None else 'None'}")
                print("Pairs:", [(ik, hex(ok)) for ik, ok in pairs])
                print("Unknown:", unknown)
            elif cmd == "a" and len(parts) == 2:
                if parts[1].lower() == "none":
                    fixed_A = None
                    print(tr("a_reset"))
                else:
                    fixed_A = parse_num(parts[1])
                    print(tr("a_set", val=hex(fixed_A)))
            elif cmd == "u":
                if len(parts) == 2:
                    crid = parse_num(parts[1])
                    unknown.append(crid)
                    print(tr("add_filter", val=hex(crid)))
                elif len(parts) == 3:
                    hint, crid = parts[1], parse_num(parts[2])
                    if hint.startswith("~"):
                        approx_ik = parse_num(hint[1:])
                        unknown.append((approx_ik, crid))
                        print(tr("add_approx", ik=approx_ik, val=hex(crid)))
                    elif "-" in hint:
                        low, high = map(parse_num, hint.split("-", 1))
                        unknown.append(((low, high), crid))
                        print(tr("add_range", low=low, high=high, val=hex(crid)))
                    else:
                        print(tr("err_hint"))
                        print(tr("help"))
                else:
                    print(tr("err_u_args"))
                    print(tr("help"))
            elif len(parts) == 2:
                ik = parse_num(parts[0])
                ok = parse_num(parts[1])
                pairs.append((ik, ok))
                print(tr("add_pair", ik=ik, ok=hex(ok)))
            else:
                print(tr("err_cmd"))
                print(tr("help"))
        except ValueError:
            print(tr("err_parse"))
            print(tr("help"))
        except KeyboardInterrupt:
            print(tr("exit"))
            break

if __name__ == "__main__":
    main()
