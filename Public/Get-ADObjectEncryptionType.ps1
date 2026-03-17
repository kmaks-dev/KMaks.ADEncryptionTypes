function Get-ADObjectEncryptionType {
    [CmdletBinding(DefaultParameterSetName = 'Identity')]
    param(
        [Parameter(
            Mandatory = $true, 
            ParameterSetName = 'Identity', 
            ValueFromPipeline = $true, 
            ValueFromPipelineByPropertyName = $true, 
            Position = 0
        )]
        [string]
        $Identity,

        [Parameter(
            Mandatory = $true, 
            ParameterSetName = 'Filter'
        )]
        [string]
        $Filter
    )

    process {
        $PSBoundParameters["Properties"] = 'msDS-SupportedEncryptionTypes'
        $PSBoundParameters["ErrorAction"] = 'Stop'

        try {
            $ADObjects = Get-ADObject @PSBoundParameters

            foreach ($Object in $ADObjects) {
                $Raw = $Object."msDS-SupportedEncryptionTypes"
                $Value = if ($null -eq $Raw) { 0 } else { [int] $Raw }
                
                [PSCustomObject]@{
                    PSTypename        = 'ADEncryption.TypeInfo'
                    Name              = $Object.Name
                    ObjectClass       = $Object.ObjectClass
                    DistinguishedName = $Object.DistinguishedName
                    RawValue          = "0x{0:X}" -f $Value
                    EncryptionTypes   = [KerberosEncryptionTypes] $Value
                }
            }
        } catch {
            Write-Error "Błąd podczas pobierania danych z AD: $($_.Exception.Message)"
        }
    }
}