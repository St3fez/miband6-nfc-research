# Mi Smart Band 6 NFC - fw 1.0.6.20 - mappa delle funzioni

Generato automaticamente da Ghidra 12.1.4 (script in `scripts/`). Nomi `guess_*` e sottosistemi sono **ipotesi** ricavate dalle stringhe di log del firmware, non simboli ufficiali.

## Layout verificato

- Immagine = file `.fw` senza i primi **0x400** byte di intestazione, mappata all'indirizzo **0x0** (ARM Cortex-M, Thumb-2, little endian).
- Tabella dei vettori a `0x0`-`0x32b`; `Reset_Handler` a `0x32c`; SP iniziale `0x20034578`.
- Codice da ~`0x32c` a ~`0x165000`; sopra ci sono stringhe di log, tabelle e dati ad alta entropia fino a `0x231243` (contenuto non identificato).
- Prova della base: 839 stringhe su 1099 sono puntate da parole del file con questa base (<=33 con qualunque altra).
- 7 vettori puntano a stub in RAM (`0x2000xxxx`): non sono mappati (codice copiato in RAM all'avvio).

## Numeri

- Funzioni: **6641** (~1079 KB di codice), di cui 996 con almeno una stringa associata.
- Copertura del codice ~80%: il resto e in parte dati letterali (pool di costanti, tabelle) e in parte codice non raggiunto da chiamate dirette né da puntatori con prologo `push {..,lr}` (foglie piccole, stub).
- Funzioni rinominate `guess_*`: 231 (una sola stringa identificatore snake_case nella funzione)

## Sottosistemi (dai nomi che il firmware scrive nei log)

| Prefisso | Nomi | Cosa sembra |
|---|---:|---|
| `nfc_*` | 56 | stack carte NFC / trasporti (CASD, CRS, AID, APDU) |
| `handle_*` | 19 | gestori di comandi |
| `wxcodepay_*` | 16 | WeChat Pay (advertising) |
| `store_*` | 14 | salvataggio dati in flash (sonno, PPG, promemoria) |
| `bx_*` | 14 | (ipotesi) canale cifrato e autorizzazione (channel manager, authorize controller) |
| `get_*` | 11 |  |
| `app_*` | 10 | livello applicativo BLE (adv, HID) |
| `sport_*` | 10 |  |
| `set_*` | 9 |  |
| `offwrist_*` | 9 |  |
| `ecf_*` | 8 | (ipotesi) comandi ricevuti dall'app: HID, MTU, motore, promemoria |
| `alipay_*` | 7 | Alipay (task, GATT client) |
| `cyttsp5_*` | 6 | controller touch Cypress CYTTSP5 |
| `event_*` | 5 | eventi di binding (auth_bind_*) |
| `sys_*` | 5 | alimentazione / caricabatteria (timeout CC/CV/pre-charge) |
| `hrm_*` | 5 | sensore cardiaco (HR, ECG, modalita sport/giornaliera) |
| `do_*` | 4 | scritture/notifiche in ingresso (nuovo avviso, voce) |
| `draw_*` | 4 |  |
| `menstrual_*` | 3 |  |
| `exit_*` | 3 |  |
| `auth2_*` | 3 |  |
| `auth_*` | 3 | autenticazione e binding con l'app |
| `motor_*` | 3 | motore vibrazione |
| `aid_*` | 3 |  |
| `selftest_*` | 3 |  |

## Funzioni per sottosistema (indirizzi in Ghidra)

### nfc_* (stack carte NFC / trasporti (CASD, CRS, AID, APDU))

| Identificatore | Funzione/i |
|---|---|
| `nfc_apdu_timer_cb` | `075d50` |
| `nfc_card_allow_swip_screen_unlock` | `073670` |
| `nfc_card_app_default_active_processing` | `074998` |
| `nfc_card_app_default_card_processing` | `074998` |
| `nfc_card_app_default_deactive_processing` | `074998` |
| `nfc_card_app_default_read_processing` | `074998` |
| `nfc_card_app_frsh_card_tbl_processing` | `07519c` |
| `nfc_card_app_frsh_card_tbl_recv_data` | `008354` |
| `nfc_card_app_general_cmd_processing` | `074c60` |
| `nfc_card_app_general_cmd_recv_data` | `00846c` |
| `nfc_card_app_get_card_details_processing` | `06fba0` |
| `nfc_card_app_get_cplc_processing` | `074c60` |

### handle_* (gestori di comandi)

| Identificatore | Funzione/i |
|---|---|
| `handle_bind_page_button` | `08e270` |
| `handle_delete_sms_cmd` | `04ee18` |
| `handle_edit_sms_content_cmd` | `04ee18` |
| `handle_evt_gap_pair_completed` | `01555c` |
| `handle_music_op_from_xiao` | `0d0fe8` |
| `handle_notify_result` | `04edb0` |
| `handle_paired_device` | `00e344` |
| `handle_query_config_info` | `04f4e0` |
| `handle_query_device_data_cmd` | `04ee18` |
| `handle_query_version_cmd` | `04ee18`, `04f4e0` |
| `handle_receive_data_complete` | `04ee18`, `04f4e0` |
| `handle_request_authorize_random_number_cmd` | `04df24` |

### wxcodepay_* (WeChat Pay (advertising))

| Identificatore | Funzione/i |
|---|---|
| `wxcodepay_adv_start` | `015384` |
| `wxcodepay_adv_stop` | `0153e4` |
| `wxcodepay_ble_write` | `04d6e4` |
| `wxcodepay_delete` | `04d598` |
| `wxcodepay_exist` | `04d62c` |
| `wxcodepay_get_ble_device_id` | `04d778` |
| `wxcodepay_get_channel_type` | `04d9e8` |
| `wxcodepay_get_device_id` | `04d710` |
| `wxcodepay_get_model_auth` | `04d834` |
| `wxcodepay_get_model_info` | `04d7e0` |
| `wxcodepay_get_sn` | `04d8f8` |
| `wxcodepay_get_tickcout` | `04d6b8` |

### store_* (salvataggio dati in flash (sonno, PPG, promemoria))

| Identificatore | Funzione/i |
|---|---|
| `store_acc_data` | `048c58` |
| `store_ad_reminder_head_to_flash` | `0408d0` |
| `store_ad_reminder_timeout` | `040b1c` |
| `store_af_ppg_data` | `048ac4` |
| `store_card_name` | `0747c4` |
| `store_clean_region` | `04a80c` |
| `store_manager_init` | `04cae8` |
| `store_od_event` | `03223c` |
| `store_rr_data` | `04807c` |
| `store_rr_data_internal` | `04807c` |
| `store_sleep_data` | `049154` |
| `store_sport_end` | `04aa54` |

### bx_* ((ipotesi) canale cifrato e autorizzazione (channel manager, authorize controller))

| Identificatore | Funzione/i |
|---|---|
| `bx_authorize_controller_init` | `04e5e8` |
| `bx_channel_manager_init` | `051328` |
| `bx_channel_manager_query_module_list` | `05169c` |
| `bx_channel_manager_register_module` | `051558` |
| `bx_channel_manager_send_to_app` | `0516e0` |
| `bx_channel_manager_set_encryption_delegate` | `051440` |
| `bx_channel_parse_packet` | `051ee8` |
| `bx_channel_serialize_packet` | `052040` |
| `bx_data_init` | `052460` |
| `bx_data_init_with_buffer_no_copy` | `0524ec` |
| `bx_free` | `0525c0` |
| `bx_malloc` | `05256c` |

### get_* (da classificare)

| Identificatore | Funzione/i |
|---|---|
| `get_acc_data_size` | `048828` |
| `get_af_ppg_size` | `0484d0` |
| `get_ancs_type` | `003694` |
| `get_city_name` | `0739fc` |
| `get_current_dial_id` | `0421f4` |
| `get_dis_card_info` | `0739fc` |
| `get_mibindding_status` | `00ad2c` |
| `get_rest_hr` | `0ecea0` |
| `get_rr_size` | `048204` |
| `get_sport_size` | `04abe0` |
| `get_sto_addr` | `01b63c` |

### app_* (livello applicativo BLE (adv, HID))

| Identificatore | Funzione/i |
|---|---|
| `app_check_valid_delete` | `04ad80` |
| `app_disconnection_req` | `015024` |
| `app_handle_ancs` | `003694` |
| `app_hid_connect` | `00e508` |
| `app_hid_disconnect` | `00e498` |
| `app_menu_init` | `088810` |
| `app_nfc_clear_card` | `06d4f0` |
| `app_set_adv_event_data` | `014ae0` |
| `app_set_adv_mode` | `014848` |
| `app_swap_cmd` | `0742f8` |

### sport_* (da classificare)

| Identificatore | Funzione/i |
|---|---|
| `sport_delete_item` | `04b514` |
| `sport_detail_storage_freespace_check` | `0beac8` |
| `sport_get_detail` | `04b3e8` |
| `sport_get_num` | `04b1b4` |
| `sport_get_summary` | `04b2fc` |
| `sport_history_trail_data_view` | `0c36b8` |
| `sport_pause_page_display` | `0c6074` |
| `sport_remind_distance` | `0c7780` |
| `sport_show` | `01721c` |
| `sport_show_sport_type_send` | `01742c` |

### set_* (da classificare)

| Identificatore | Funzione/i |
|---|---|
| `set_activity_recognize_sensitivity` | `0ece74` |
| `set_card_name_cmd` | `0747c4` |
| `set_default_card` | `071558` |
| `set_hr_enable` | `0eceec` |
| `set_nfc_card_aid` | `00acbc` |
| `set_other_cmd_handle` | `00ad2c` |
| `set_phone_mute_sate` | `010990` |
| `set_quality_process` | `111174` |
| `set_rest_hr` | `0c1d64` |

### offwrist_* (da classificare)

| Identificatore | Funzione/i |
|---|---|
| `offwrist_start_green_confirm` | `111798` |
| `offwrist_unwear_activity_continuously_less` | `11153c` |
| `offwrist_unwear_angle` | `11140c` |
| `offwrist_unwear_hr_continuously_more_100` | `111458` |
| `offwrist_unwear_hr_continuously_more_110` | `111458` |
| `offwrist_unwear_hr_continuously_more_120` | `111458` |
| `offwrist_unwear_hr_continuously_more_130` | `111458` |
| `offwrist_unwear_low_activity` | `11153c` |
| `offwrist_unwear_transit` | `111798` |

### ecf_* ((ipotesi) comandi ricevuti dall'app: HID, MTU, motore, promemoria)

| Identificatore | Funzione/i |
|---|---|
| `ecf_delete_dial_ids` | `00c8ac` |
| `ecf_get_mtu_size_handle` | `00ad2c` |
| `ecf_get_store_state` | `00ad2c` |
| `ecf_handle_hid_conn_status_cmd` | `00ad2c` |
| `ecf_set_access_card_name` | `00c8ac` |
| `ecf_set_ad_reminder_data` | `00c8ac` |
| `ecf_set_custom_motor` | `00c8ac` |
| `ecf_two_way_cmd_handle` | `00ad2c` |

### alipay_* (Alipay (task, GATT client))

| Identificatore | Funzione/i |
|---|---|
| `alipay_adv_start` | `01555c` |
| `alipay_adv_stop` | `01555c` |
| `alipay_end_binding` | `0a8698` |
| `alipay_gattc_set_value` | `01b8a8` |
| `alipay_start_binding` | `0a8650` |
| `alipay_task_deinit` | `01b5fc` |
| `alipay_task_init` | `01b5a4` |

### cyttsp5_* (controller touch Cypress CYTTSP5)

| Identificatore | Funzione/i |
|---|---|
| `cyttsp5_hardware_close` | `030638` |
| `cyttsp5_hardware_open` | `0305a0` |
| `cyttsp5_presence` | `0304b8` |
| `cyttsp5_read_default_nosize` | `02fbc8` |
| `cyttsp5_wait_and_check_cmd_id` | `02fc68` |
| `cyttsp5_wait_power_cmd` | `02ff18` |

### event_* (eventi di binding (auth_bind_*))

| Identificatore | Funzione/i |
|---|---|
| `event_auth_bind_disconnect` | `012314` |
| `event_auth_bind_notif_display` | `012070`, `0120e4` |
| `event_auth_bind_start` | `012070`, `0123fc` |
| `event_auth_bind_success` | `012070`, `0131e4` |
| `event_auth_bind_unbind` | `012070`, `013048` |

## Punti d'ingresso e funzioni notevoli

| Indirizzo | Nome in Ghidra | Cosa fa (da stringhe verificate) |
|---|---|---|
| `00032c` | `Reset_Handler` | avvio: chiama 0x21c, 0x420 e uno stub a 0xdab68 (decodificato a mano) |
| `000588` | `FUN_00000588` | log di avvio: ID flash e PSRAM, tipo di flash (W25Q256/GD25LQ256/DS25M4BA), motivo del reset (hardfault, watchdog, stack overflow) |
| `105054` | `FUN_00105054` | altro punto con messaggi di reset hardfault / watchdog |
| `063a78` | `FUN_00063a78` | altro punto con messaggio di reset hardfault |
| `000bc8` | `FUN_00000bc8` | SysInit (stringa 'SysInit') |
| `01555c` | `FUN_0001555c` | profile_task: task del profilo BLE |
| `017a30` | `guess_tp_task` | tp_task: task del touch |
| `052e9c` | `FUN_00052e9c` | 'DFU TASK': aggiornamento firmware |
| `052784` | `FUN_00052784` | messaggi DFU (get dfu task message) |
| `01403c` | `FUN_0001403c` | [OTA OPCM] invio dati |
| `012480` | `FUN_00012480` | ECDH: chiave privata e pubblica dell'altro lato |
| `012954` | `FUN_00012954` | binding: chiave AES e numero casuale |
| `009650` | `FUN_00009650` | auth_confirm_req_handle |
| `0091e0` | `FUN_000091e0` | auth2_verify_signature (invia apdu) |
| `04e5e8` | `FUN_0004e5e8` | bx_authorize_controller_init |
| `051328` | `FUN_00051328` | bx_channel_manager_init |
| `04df24` | `FUN_0004df24` | handle_start_cloud_binding_cmd |
| `02eda0` | `FUN_0002eda0` | [LCD] id, backlight, modo |
| `02f69c` | `FUN_0002f69c` | ID e IC del display |
| `010c30` | `FUN_00010c30` | [USB] attach / detach (caricatore) |
| `010f2c` | `FUN_00010f2c` | [APP VOICE ASSISTANT CONTROL] |
| `014848` | `guess_app_set_adv_mode` | app_set_adv_mode: advertising alipay/wxcodepay |
| `013750` | `guess_nfc_selftest_process` | nfc_selftest_process |
| `013d50` | `guess_motor_set_custom` | motor_set_custom |
| `03cc80` | `guess_gsensor_init` | gsensor_init (BMI260 / LSM6DSO) |
| `034260` | `guess_hrm_switch_ecg_mode` | hrm_switch_ecg_mode |
| `032114` | `guess_spo2_mode_switch` | spo2_mode_switch |
| `016480` | `guess_rain_shower` | meteo: 'weather location', '[KONGMING]:forcase weather' |
| `005e38` | `FUN_00005e38` | code di sveglie (AlarmClockQueue2) |
| `005f5c` | `FUN_00005f5c` | [Alarm] TriggerIndex |

## Come usarla in Ghidra

> Il database Ghidra non e incluso in questo repository (contiene il firmware
> disassemblato). Ricrealo dal tuo `.fw`: importalo in Ghidra, poi lancia gli
> script in `scripts/ghidra/` (`SetupMB6.java` imposta il layout di memoria,
> `MapFunctions.java` rinomina le funzioni dalle stringhe, `make_map.py` esporta
> i CSV).

- `G` = vai a indirizzo. *Window > Defined Strings* per le stringhe; *Window > Function Window* per la lista.
- Commenti di testata (plate) sulle funzioni elencano le stringhe che riferiscono e la categoria stimata.
- `output/functions.csv`: tutte le funzioni (indirizzo, dimensione, chiamanti, categoria, stringhe).
- `output/string_xrefs.csv`: per ogni stringa, le funzioni che la usano.

## Limiti noti

- ~5645 funzioni non hanno nessuna stringa: restano `FUN_xxxxxxxx` (funzioni di supporto, matematica, driver).
- Le categorie sono euristiche sulle stringhe; una funzione che logga un nome non e per forza quella con quel nome.
- Gli handler in RAM, le periferiche (0x40000000+) e il SoC non sono modellati: i registri appaiono come indirizzi nudi.
- Nessuna verifica su hardware: nulla e stato eseguito ne scritto sulla band.
