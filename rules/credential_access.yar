rule Browser_Credential_Stores
{
    meta:
        description = "References several browser files that hold passwords, cookies or keys"
        severity = "high"
    strings:
        $login = "Login Data" ascii wide
        $state = "Local State" ascii wide
        $cookies = "\\Network\\Cookies" ascii wide
        $webdata = "Web Data" ascii wide
        $firefox_logins = "logins.json" ascii wide
        $firefox_keys = "key4.db" ascii wide
        $crypt = "CryptUnprotectData" ascii wide
        $encrypted = "encrypted_key" ascii wide
    condition:
        3 of them
}

rule Discord_Token_Storage
{
    meta:
        description = "References the local storage of a Discord client"
        severity = "medium"
    strings:
        $leveldb = "Local Storage\\leveldb" ascii wide nocase
        $leveldb_escaped = "Local Storage\\\\leveldb" ascii wide nocase
        $discord = "discord" ascii wide nocase
        $marker = "dQw4w9WgXcQ:" ascii wide
    condition:
        $marker or ($discord and any of ($leveldb, $leveldb_escaped))
}

rule Cryptocurrency_Wallets
{
    meta:
        description = "References the data of several cryptocurrency wallets"
        severity = "medium"
    strings:
        $exodus = "exodus.wallet" ascii wide nocase
        $electrum = "Electrum\\wallets" ascii wide nocase
        $atomic = "atomic\\Local Storage" ascii wide nocase
        $ethereum = "Ethereum\\keystore" ascii wide nocase
        $metamask = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $bitcoin = "wallet.dat" ascii wide nocase
    condition:
        2 of them
}
