rule Discord_Webhook_URL
{
    meta:
        description = "Contains a complete Discord webhook URL"
        severity = "high"
    strings:
        $url = /discord(app)?\.com\/api\/(v[0-9]{1,2}\/)?webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]{60,68}/ ascii wide nocase
    condition:
        $url
}

rule Telegram_Bot_Send_Method
{
    meta:
        description = "References the Telegram Bot API together with a method that sends data"
        severity = "high"
    strings:
        $host = "api.telegram.org" ascii wide nocase
        $document = "sendDocument" ascii wide nocase
        $message = "sendMessage" ascii wide nocase
        $photo = "sendPhoto" ascii wide nocase
    condition:
        $host and any of ($document, $message, $photo)
}

rule Reversed_Webhook_URL
{
    meta:
        description = "Contains a Discord webhook path written backwards"
        severity = "high"
    strings:
        $path = "skoohbew/ipa/moc." ascii wide nocase
    condition:
        $path
}
