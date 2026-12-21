-- T-SQL (SQL Server): [brackets], TOP, IDENTITY, NVARCHAR, MERGE, OUTPUT, GO batch separator, variables
CREATE TABLE [dbo].[country] (
    [id] INT IDENTITY(1, 1) PRIMARY KEY,
    [name] NVARCHAR(64) NOT NULL UNIQUE,
    [population] BIGINT NOT NULL
);
GO
DECLARE @name NVARCHAR(64) = N'norway';
MERGE [dbo].[country] AS target
USING (SELECT @name AS [name], 5000000 AS [population]) AS source
ON target.[name] = source.[name]
WHEN MATCHED THEN UPDATE SET [population] = source.[population]
WHEN NOT MATCHED THEN INSERT ([name], [population]) VALUES (source.[name], source.[population])
OUTPUT $action, inserted.[name];
SELECT TOP (5) [name], ISNULL([population], 0) AS pop FROM [dbo].[country] WITH (NOLOCK) ORDER BY pop DESC;
GO
