# Careful version: an entry that would leave the target folder is refused.
require 'zip'

def unpack(file, target)
  root = File.expand_path(target)
  Zip::File.open(file) do |archive|
    archive.each do |entry|
      out = File.expand_path(File.join(root, entry.name))
      next unless out.start_with?(root + File::SEPARATOR)

      entry.extract(out)
    end
  end
end
