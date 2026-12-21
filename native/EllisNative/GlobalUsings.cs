// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Text.Json;
global using System.Text.Json.Nodes;
global using System.Threading;
global using System.Threading.Tasks;
global using Ellis.Core;
global using Ellis.Engine;
global using System.Globalization;
global using System.Text.RegularExpressions;

// Windows' own DLLs are only ever loaded from System32. Setup runs from Downloads, where a DLL of the same name put
// next to it would otherwise be found first.
[assembly: System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
