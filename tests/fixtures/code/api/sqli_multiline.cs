var a = $"SELECT Id FROM Users WHERE Id = {id}";
var b = $@"SELECT Id
    FROM Users
    WHERE Id = {id}";
var c = $"Selected {n} files";
var q = $@"SELECT ""Id"" FROM Users WHERE Id = {id}";
var r = $@"SELECT ""Id""
    FROM Users
    WHERE Id = {id}";
var s = @"SELECT ""Id"" FROM Users WHERE Id = 1";
var t = @$"SELECT ""Id"" FROM Users WHERE Id = {id}";
