function Greet {
    param([string]$Name
    Write-Output "Hello, $Name"
}

Greet -Name world
