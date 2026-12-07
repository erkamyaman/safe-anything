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
var q = "SELECT " + cols + " FROM users WHERE id = " + uid;
var r = "SELECT " + cols + " FROM users WHERE id = '1'";
var w = "SELECT " + cols +
    " FROM users WHERE id = " + uid;
var x = @$"SELECT ""Id""
    FROM Users WHERE Name = '{{id}}'";
var y = @$"SELECT ""Id""
    FROM Users WHERE Name = '{{x}}' AND Id = {id}";
var z = @$"SELECT ""Id""
    FROM Users WHERE Id = {{{id}}}";
var u = @$"SELECT Id
    FROM Users WHERE Name = '{{id}}'";
var v = $@"SELECT Id
    FROM Users WHERE Name = '{{id}}'";
var w = @$"SELECT Id
    FROM Users WHERE Name = '{id}'";
var x = $@"SELECT Id FROM Users WHERE Name = '{{id}}'";
var y = $@"SELECT Id FROM Users WHERE Name = '{id}'";
var rows = db.Query(
/* query */$"SELECT id FROM users WHERE id = {id}");
var ok = db.Query(
/* query */$"SELECT id FROM users WHERE id = 1");
var v = @$"SELECT Id FROM Users WHERE Name = '{{id}}'";
var b = $"SELECT Id FROM Users WHERE Name = '{{id}}'";
