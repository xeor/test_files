require ["fileinto", "reject", "envelope", "variables", "vacation", "imap4flags", "body"];

if header :contains "Authentication-Results" "dmarc=fail" {
    reject "DMARC failure";
    stop;
}
if address :is :domain "from" "example.invalid" {
    fileinto "Junk";
    stop;
}
if body :text :contains "password expires" {
    addflag "\\Flagged";
    fileinto "Suspicious";
}
if envelope :matches "to" "*+*@test-files.example" {
    set :lower "tag" "${2}";
    fileinto "Tagged/${tag}";
}
if header :matches "subject" "Out of office*" {
    discard;
}
vacation :days 7 :subject "Away" :addresses ["john.doe@test-files.example"] "Back on Monday.";
