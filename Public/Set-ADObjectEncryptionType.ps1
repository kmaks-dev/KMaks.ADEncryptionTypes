function Set-ADObjectEncryptionType {
    [CmdletBinding(DefaultParameterSetName = 'EncryptionSwitches', SupportsShouldProcess = $true)]
    param(
        [Parameter(
            Mandatory = $true,
            ParameterSetName = 'EncryptionSwitches',
            ValueFromPipeline = $true,
            ValueFromPipelineByPropertyName = $true
        )]
        [Parameter(
            Mandatory = $true,
            ParameterSetName = 'ClearMode',
            ValueFromPipeline = $true,
            ValueFromPipelineByPropertyName = $true
        )]
        [Alias('DistinguishedName')]
        [string]
        $Identity,

        [Parameter(ParameterSetName = 'EncryptionSwitches')]
        [switch]
        $AES256,

        [Parameter(ParameterSetName = 'EncryptionSwitches')]
        [switch]
        $AES128,

        [Parameter(ParameterSetName = 'EncryptionSwitches')]
        [switch]
        $RC4,

        [Parameter(ParameterSetName = 'EncryptionSwitches')]
        [switch]
        $DES_CRC,

        [Parameter(ParameterSetName = 'EncryptionSwitches')]
        [switch]
        $DES_MD5,

        [Parameter(Mandatory = $true, ParameterSetName = 'ClearMode')]
        [switch]
        $Clear
    )

    process {
        try {
            $ADObject = Get-ADObject -Identity $Identity -Properties msDS-SupportedEncryptionTypes -ErrorAction Stop
        }
        catch {
            Write-Error "Failed to find object with identity: '$Identity'. $($_.Exception.Message)"
            return
        }

        if ($PSCmdlet.ParameterSetName -eq 'ClearMode') {
            $currentValue = $ADObject."msDS-SupportedEncryptionTypes"
            $targetDesc = "Removing msDS-SupportedEncryptionTypes attribute (reverting to system default)"
            
            if ($PSCmdlet.ShouldProcess($ADObject.DistinguishedName, $targetDesc)) {
                if ($null -ne $currentValue) {
                    Set-ADObject -Identity $ADObject.DistinguishedName -Remove @{"msDS-SupportedEncryptionTypes" = $currentValue}
                }
            }
        }
        else {
            $newValue = 0
            if ($AES256)  { $newValue += [int][KerberosEncryptionTypes]::AES256_CTS_HMAC_SHA1_96 }
            if ($AES128)  { $newValue += [int][KerberosEncryptionTypes]::AES128_CTS_HMAC_SHA1_96 }
            if ($RC4)     { $newValue += [int][KerberosEncryptionTypes]::RC4_HMAC }
            if ($DES_CRC) { $newValue += [int][KerberosEncryptionTypes]::DES_CBC_CRC }
            if ($DES_MD5) { $newValue += [int][KerberosEncryptionTypes]::DES_CBC_MD5 }

            $actionMsg = "Set encryption to 0x{0:X} ([KerberosEncryptionTypes] {1})" -f $newValue, ([KerberosEncryptionTypes]$newValue)
            
            if ($PSCmdlet.ShouldProcess($ADObject.DistinguishedName, $actionMsg)) {
                Set-ADObject -Identity $ADObject.DistinguishedName -Replace @{"msDS-SupportedEncryptionTypes" = $newValue}
            }
        }
    }
}