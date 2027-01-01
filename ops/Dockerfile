FROM mcr.microsoft.com/dotnet/sdk:10.0.405-noble@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60 AS build-base
WORKDIR /source
COPY global.json Directory.Build.props ./
COPY src/ src/
COPY contracts/ contracts/

FROM build-base AS parser-build
ARG PARSER_PACKAGE_VERSION=1.0.0
RUN dotnet restore src/DeviceConnect.Plugin.SampleParser/DeviceConnect.Plugin.SampleParser.csproj --locked-mode && \
    dotnet publish src/DeviceConnect.Plugin.SampleParser/DeviceConnect.Plugin.SampleParser.csproj \
      --no-restore -c Release -p:ParserPackageVersion="${PARSER_PACKAGE_VERSION}" -o /out

FROM scratch AS parser-export
COPY --from=parser-build /out/ /

FROM build-base AS capture-parser-build
ARG CAPTURE_PARSER_PACKAGE_VERSION=2.0.0
RUN dotnet restore src/DeviceConnect.Plugin.CaptureParser/DeviceConnect.Plugin.CaptureParser.csproj --locked-mode && \
    dotnet publish src/DeviceConnect.Plugin.CaptureParser/DeviceConnect.Plugin.CaptureParser.csproj \
      --no-restore -c Release -p:CaptureParserPackageVersion="${CAPTURE_PARSER_PACKAGE_VERSION}" -o /capture-out

FROM scratch AS capture-parser-export
COPY --from=capture-parser-build /capture-out/ /

FROM build-base AS app-build
ARG APP
RUN test -n "${APP}" && dotnet restore "src/${APP}/${APP}.csproj" --locked-mode && \
    dotnet publish "src/${APP}/${APP}.csproj" --no-restore -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-noble@sha256:482bca7e7729e4a3231f67968b91a9ae167943e8d9f1c9b3e8f4ec0216c3afeb AS runtime
WORKDIR /app
ENV DOTNET_EnableDiagnostics=0
USER 16540:16540

FROM runtime AS app
COPY --from=app-build /out/ ./
