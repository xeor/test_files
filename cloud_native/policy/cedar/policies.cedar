// Anyone in the viewers group can read countries
permit (
    principal in Group::"viewers",
    action == Action::"read",
    resource is Country
);

// Admins can do anything, but only from the office network
permit (
    principal in Group::"admins",
    action,
    resource
)
when { context.source_ip.isInRange(ip("192.0.2.0/24")) };

// Nobody deletes a country with more than a billion people
forbid (
    principal,
    action == Action::"delete",
    resource is Country
)
when { resource.population > 1000000000 };
