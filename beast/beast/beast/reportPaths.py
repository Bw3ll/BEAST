import ntpath
import pathlib
import re


class ReportPaths:
    def __init__(self, sourcePath, root=None):
        self.root = pathlib.Path(root) if root is not None else self.findRoot()
        self.appName = self.safeAppName(sourcePath)

    @staticmethod
    def findRoot():
        source = pathlib.Path(__file__).resolve()
        for parent in source.parents:
            if (parent / 'docs').is_dir() or (parent / 'Docs').is_dir():
                return parent / 'logs'
        return source.parents[2] / 'logs'

    @staticmethod
    def safeAppName(sourcePath):
        name = ntpath.splitext(ntpath.basename(str(sourcePath).split('::')[-1]))[0]
        name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', name).strip(' .')[:100] or 'unnamed'
        reserved = {'CON', 'PRN', 'AUX', 'NUL', 'CLOCK$', 'CONIN$', 'CONOUT$'}
        reserved.update('COM' + str(number) for number in range(1, 10))
        reserved.update('LPT' + str(number) for number in range(1, 10))
        if name.upper().split('.')[0] in reserved or name.casefold() == 'default':
            name = 'sample_' + name
        return name

    def appDirectory(self):
        return self.root / self.appName

    def jsonDirectory(self, category=None):
        directory = self.appDirectory() / '.json'
        return directory / category if category is not None else directory

    def textDirectory(self, category=None):
        directory = self.appDirectory()
        return directory / category if category is not None else directory

    def defaultDirectory(self):
        return self.root / 'default'
