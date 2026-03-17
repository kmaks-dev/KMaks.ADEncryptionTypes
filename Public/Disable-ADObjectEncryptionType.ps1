function Disable-ADObjectEncryptionType {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [ValidateScript({
            if ($PSBoundParameters.Keys -match 'AES256|AES128|RC4|DES_CRC|DES_MD5') { 
                return $true 
            } else {
                throw "At least one encryption switch (-AES256, -AES128, -RC4, -DES_CRC, or -DES_MD5) must be specified to disable."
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

        # Safety check: Cannot bitwise disable on a null attribute
        if ($Object.IsDefault) {
            Write-Warning "Object '$Identity' has no encryption types set (Default). Use Enable- or Set- instead."
            return
        }

        $SetParams = @{ Identity = $Identity }
        
        # Propagation of common parameters
        if ($PSBoundParameters.ContainsKey('Confirm')) { $SetParams['Confirm'] = $Confirm }
        if ($PSBoundParameters.ContainsKey('Verbose')) { $SetParams['Verbose'] = $Confirm }
        if ($PSBoundParameters.ContainsKey('WhatIf')) { $SetParams['WhatIf'] = $WhatIf }

        $CurrentValue = [int]$Object.EncryptionTypes

        # Subtractive logic: 
        # We pass 'true' to Set- only if the bit IS currently set AND user DID NOT want to disable it.
        if (($CurrentValue -band 1)  -and -not $DES_CRC) { $SetParams.DES_CRC = $true }
        if (($CurrentValue -band 2)  -and -not $DES_MD5) { $SetParams.DES_MD5 = $true }
        if (($CurrentValue -band 4)  -and -not $RC4)     { $SetParams.RC4     = $true }
        if (($CurrentValue -band 8)  -and -not $AES128)  { $SetParams.AES128  = $true }
        if (($CurrentValue -band 16) -and -not $AES256)  { $SetParams.AES256  = $true }

        # Calculate the resulting mask for reporting and change detection
        $NewValue = 0
        if ($SetParams.DES_CRC) { $NewValue += 1 }
        if ($SetParams.DES_MD5) { $NewValue += 2 }
        if ($SetParams.RC4)     { $NewValue += 4 }
        if ($SetParams.AES128)  { $NewValue += 8 }
        if ($SetParams.AES256)  { $NewValue += 16 }

        # Prepare Verbose descriptions
        $CurrentDesc = "$([KerberosEncryptionTypes]$CurrentValue)"
        $TargetDesc  = if ($NewValue -eq 0) { "None (0x0)" } else { "$([KerberosEncryptionTypes]$NewValue)" }
        
        Write-Verbose -Message "Object: $($Object.Name)"
        Write-Verbose -Message ("  Current: $CurrentDesc (0x{0:X})" -f $CurrentValue)
        Write-Verbose -Message ("  Desired: $TargetDesc (0x{0:X})" -f $NewValue)

        # Execute only if a change is detected
        if ($CurrentValue -eq $NewValue) {
            Write-Verbose "No changes required. The specified encryption types are already disabled."
        } else {
            Write-Verbose "Executing Set-ADObjectEncryptionType with reduced bitmask..."
            Set-ADObjectEncryptionType @SetParams
        }
    }
}