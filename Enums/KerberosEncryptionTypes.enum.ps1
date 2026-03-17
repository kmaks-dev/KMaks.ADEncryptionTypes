[Flags()]
enum KerberosEncryptionTypes {
    None = 0
    DES_CBC_CRC = 1
    DES_CBC_MD5 = 2
    RC4_HMAC = 4
    AES128_CTS_HMAC_SHA1_96 = 8
    AES256_CTS_HMAC_SHA1_96 = 16
    AES_Future_Use = 32
}

enum KerberosTicketETYPE {
    DES_CBC_CRC = 0x1
    DES_CBC_MD5 = 0x3
    RC4_HMAC    = 0x17  # To jest Twoje 0x17 (23)
    AES128_CTS  = 0x11  # 17
    AES256_CTS  = 0x12  # 18
}