# SPDX-FileCopyrightText: 2013 Test Files <dev@test-files.example>
# SPDX-License-Identifier: MIT


def own_code():
    return 1


# SPDX-SnippetBegin
# SPDX-SnippetCopyrightText: 2010 Upstream Project <upstream@test-files.example>
# SPDX-License-Identifier: Apache-2.0
def vendored_code():
    return 2
# SPDX-SnippetEnd
