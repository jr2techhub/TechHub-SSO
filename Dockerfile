FROM mcr.microsoft.com/dotnet/sdk:9.0 AS build
WORKDIR /src

COPY ["src/TechHub.SSO.Api/TechHub.SSO.Api.csproj", "src/TechHub.SSO.Api/"]
COPY ["src/TechHub.SSO.Core/TechHub.SSO.Core.csproj", "src/TechHub.SSO.Core/"]
RUN dotnet restore "src/TechHub.SSO.Api/TechHub.SSO.Api.csproj"

COPY . .
RUN dotnet publish "src/TechHub.SSO.Api/TechHub.SSO.Api.csproj" \
    --no-restore \
    --configuration Release \
    --output /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:9.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish .
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "TechHub.SSO.Api.dll"]
