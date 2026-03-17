function Enable-ADObjectEncryptionType {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [ValidateScript({
            if ($PSBoundParameters.Keys -match 'AES256|AES128|RC4|DES_CRC|DES_MD5') { 
                return $true 
            } else {
                throw "At least one encryption switch (-AES256, -AES128, -RC4, -DES_CRC, or -DES_MD5) must be specified."
            }
        })]
        [Alias('DistinguishedName')]
        [string]
        $Identity,

        [Parameter(Mandatory = $false)]
        [switch]
        $AES256,
        
        [Parameter(Mandatory = $false)]
        [switch]
        $AES128,
        
        [Parameter(Mandatory = $false)]
        [switch]
        $RC4,
        
        [Parameter(Mandatory = $false)]
        [switch]
        $DES_CRC,

        [Parameter(Mandatory = $false)]
        [switch]
        $DES_MD5
    )

    process {
        $Object = Get-ADObjectEncryptionType -Identity $Identity
        if (-not $Object) { return }

        $SetParams = @{ Identity = $Identity }
        
        # Propagation of common parameters
        if ($PSBoundParameters.ContainsKey('Confirm')) { $SetParams['Confirm'] = $Confirm }
        if ($PSBoundParameters.ContainsKey('Verbose')) { $SetParams['Verbose'] = $Confirm }
        if ($PSBoundParameters.ContainsKey('WhatIf')) { $SetParams['WhatIf'] = $WhatIf }

        $CurrentValue = if ($Object.IsDefault) { 0 } else { [int]$Object.EncryptionTypes }

        # Additive logic: include bit if already set OR if switch is present
        if ($DES_CRC -or ($CurrentValue -band 1))  { $SetParams.DES_CRC = $true }
        if ($DES_MD5 -or ($CurrentValue -band 2))  { $SetParams.DES_MD5 = $true }
        if ($RC4     -or ($CurrentValue -band 4))  { $SetParams.RC4     = $true }
        if ($AES128  -or ($CurrentValue -band 8))  { $SetParams.AES128  = $true }
        if ($AES256  -or ($CurrentValue -band 16)) { $SetParams.AES256  = $true }

        # Calculate New Value for reporting and change tracking
        $NewValue = 0
        if ($SetParams.DES_CRC) { $NewValue += 1 }
        if ($SetParams.DES_MD5) { $NewValue += 2 }
        if ($SetParams.RC4)     { $NewValue += 4 }
        if ($SetParams.AES128)  { $NewValue += 8 }
        if ($SetParams.AES256)  { $NewValue += 16 }

        # Prepare Verbose descriptions
        $CurrentDesc = if ($Object.IsDefault) { "Not Set (Default)" } else { "$([KerberosEncryptionTypes]$CurrentValue)" }
        $TargetDesc  = "$([KerberosEncryptionTypes]$NewValue)"
        
        Write-Verbose -Message "Object: $($Object.Name)"
        Write-Verbose -Message ("  Current: $CurrentDesc (0x{0:X})" -f $CurrentValue)
        Write-Verbose -Message ("  Desired: $TargetDesc (0x{0:X})" -f $NewValue)

        # Execute only if a change is detected
        if ($CurrentValue -eq $NewValue) {
            Write-Verbose "No changes required. Object already supports the requested encryption types."
        } else {
            Write-Verbose "Executing Set-ADObjectEncryptionType with calculated bitmask..."
            Set-ADObjectEncryptionType @SetParams
        }
    }
}