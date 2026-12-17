package main

// Texts of the invite page. Russian first: that is what the family reads.
var inviteStrings = map[string]map[string]string{
	"ru": {
		"title":         "Семейный VPN",
		"hello":         ", здравствуйте!",
		"lead":          "Три шага, пара минут. Страницу не закрывайте: она покажет, что всё получилось.",
		"lead_progress": "Приложение установлено. Остался последний шаг.",
		"mb":            "МБ",

		"s1_title":     "Скачайте приложение",
		"s1_btn":       "Скачать приложение",
		"s1_hint":      "Загрузка начнётся сама. Если не началась, нажмите кнопку.",
		"s1_done":      "Скачано",
		"webview":      "Не скачивается?",
		"webview_link": "Открыть страницу в Chrome",

		"s2_title": "Установите его",
		"s2_done":  "Установлено",
		"s2_text":  "Если браузер предупредит, что файл может быть опасен, нажмите «Всё равно скачать». Когда файл скачается, нажмите «Открыть» в появившемся сообщении, затем «Установить».",
		"s2_q1":    "Телефон просит разрешение на установку",
		"s2_a1":    "Нажмите «Настройки», включите «Разрешить установку из этого источника» и вернитесь кнопкой «Назад».",
		"s2_q2":    "Samsung пишет, что установка заблокирована",
		"s2_a2":    "Мешает «Автоблокировщик». Откройте Настройки → Безопасность и конфиденциальность → Автоблокировщик, выключите его и откройте скачанный файл ещё раз.",
		"s2_q3":    "Появилось окно «Google Play Защита»",
		"s2_a3":    "Нажмите «Подробнее», затем «Всё равно установить». Если предложат отправить приложение на проверку, можно отказаться.",
		"s2_q4":    "Не могу найти скачанный файл",
		"s2_a4":    "В Chrome нажмите ⋮ в правом верхнем углу, затем «Скачанные файлы». Или откройте приложение «Файлы» либо «Мои файлы», папку «Загрузки».",
		"s2_again": "Скачать ещё раз",

		"s3_title": "Откройте приложение и включите VPN",
		"s3_done":  "VPN включён",
		"s3_text":  "После установки нажмите «Открыть». В приложении нажмите большую кнопку «Включить VPN» и разрешите подключение.",
		"s3_btn":   "Открыть приложение",
		"noapp":    "Приложение ещё не установлено. Сначала шаги 1 и 2.",

		"done_title": "Готово, VPN работает",
		"done_text":  "Страницу можно закрыть.",

		"desktop_text": "Приложение ставится на телефон с Android. Откройте на нём эту же ссылку:",
		"ios_text":     "Эта ссылка для телефона с Android. Для iPhone нужна другая: попросите её у того, кто прислал эту.",

		"closed_title":      "Ссылка больше не действует",
		"closed_text":       "Попросите новую у того, кто её прислал.",
		"unavailable_title": "Приложение пока недоступно",
		"unavailable_text":  "Попробуйте через несколько минут.",
		"notfound_title":    "Ссылка не найдена",
		"notfound_text":     "Проверьте, что ссылка скопирована целиком.",

		"help":         "Что-то не получается?",
		"help_default": "Напишите тому, кто прислал ссылку.",
	},
	"en": {
		"title":         "Family VPN",
		"hello":         ", hello!",
		"lead":          "Three steps, a couple of minutes. Keep this page open: it shows when everything has worked.",
		"lead_progress": "The app is installed. One step left.",
		"mb":            "MB",

		"s1_title":     "Download the app",
		"s1_btn":       "Download the app",
		"s1_hint":      "The download starts by itself. If it does not, tap the button.",
		"s1_done":      "Downloaded",
		"webview":      "Nothing downloads?",
		"webview_link": "Open this page in Chrome",

		"s2_title": "Install it",
		"s2_done":  "Installed",
		"s2_text":  "If the browser warns that the file may be harmful, tap “Download anyway”. When the file has downloaded, tap “Open” in the message that appears, then “Install”.",
		"s2_q1":    "The phone asks for permission to install",
		"s2_a1":    "Tap “Settings”, turn on “Allow from this source” and go back with the Back button.",
		"s2_q2":    "Samsung says the installation is blocked",
		"s2_a2":    "Auto Blocker is in the way. Open Settings → Security and privacy → Auto Blocker, turn it off and open the downloaded file again.",
		"s2_q3":    "A “Google Play Protect” window appeared",
		"s2_a3":    "Tap “More details”, then “Install anyway”. If it offers to send the app for scanning, you can decline.",
		"s2_q4":    "I cannot find the downloaded file",
		"s2_a4":    "In Chrome tap ⋮ in the top right corner, then “Downloads”. Or open the “Files” or “My Files” app, folder “Downloads”.",
		"s2_again": "Download again",

		"s3_title": "Open the app and turn the VPN on",
		"s3_done":  "The VPN is on",
		"s3_text":  "After the installation tap “Open”. In the app tap the big “Turn on VPN” button and allow the connection.",
		"s3_btn":   "Open the app",
		"noapp":    "The app is not installed yet. Do steps 1 and 2 first.",

		"done_title": "Done, the VPN works",
		"done_text":  "You can close this page.",

		"desktop_text": "The app is for an Android phone. Open this same link on it:",
		"ios_text":     "This link is for an Android phone. An iPhone needs a different one: ask the person who sent you this one.",

		"closed_title":      "This link no longer works",
		"closed_text":       "Ask the person who sent it for a new one.",
		"unavailable_title": "The app is not available right now",
		"unavailable_text":  "Try again in a few minutes.",
		"notfound_title":    "Link not found",
		"notfound_text":     "Check that the whole link was copied.",

		"help":         "Something does not work?",
		"help_default": "Write to the person who sent you the link.",
	},
}
