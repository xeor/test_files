require "fileinto";
if header :contains "subject" "test" {
    fileinto "Test"
}
redirect :unknown "postmaster@example.invalid";
