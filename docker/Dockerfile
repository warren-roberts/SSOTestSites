ARG PROJECT
FROM mcr.microsoft.com/dotnet/sdk:11.0.100 AS build
WORKDIR /src
COPY . .
ARG PROJECT
RUN dotnet restore "$PROJECT" --configfile NuGet.Config
RUN dotnet publish "$PROJECT" -c Release --no-restore -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0.9 AS final
USER root
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app/publish .
ARG APP_DLL
ENV APP_DLL=${APP_DLL}
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080 8443
USER $APP_UID
ENTRYPOINT ["sh", "-c", "dotnet $APP_DLL"]
